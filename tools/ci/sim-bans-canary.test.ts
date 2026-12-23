// Committed controls for the determinism-ban canary's own steps (docs/settings-checklist.md
// item 43; M2-WP1 verification pass, V3): each test fails when the step it covers is
// reverted, so a regression cannot pass 155 of 155 as the first fixes of G and H could.
//
// Run from the repo root: node --test tools/ci/sim-bans-canary.test.ts

import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';

const root = execFileSync('git', ['rev-parse', '--show-toplevel'], {
  cwd: import.meta.dirname,
  env: Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_'))),
  encoding: 'utf8',
}).trim();
const canary = join(root, 'tools', 'ci', 'sim-bans-canary.sh');
const scratch = mkdtempSync(join(tmpdir(), 'sim-bans-canary-test-'));
after(() => rmSync(scratch, { recursive: true, force: true }));

function run(...args: string[]): { status: number | null; stdout: string; stderr: string } {
  const r = spawnSync('bash', [canary, ...args], { cwd: root, encoding: 'utf8' });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

function file(name: string, text: string): string {
  const p = join(scratch, name);
  mkdirSync(join(p, '..'), { recursive: true });
  writeFileSync(p, text);
  return p;
}

test('G: --list plants a ban written on the key line (fails if the canary reads with its own awk again)', () => {
  const toml = file('g/clippy.toml', 'disallowed-types = [{ path = "f64x", reason = "typo" },\n  { path = "f32" },\n]\ndisallowed-methods = [ { path = "std::env::var" } ]\n');
  const r = run('--list', toml);
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(r.stdout.trim().split('\n'), ['type f64x', 'type f32', 'method std::env::var']);
});

test('G, prose control: --list plants no ban that only a comment holds, nor an allow-invalid one', () => {
  const toml = file('gp/clippy.toml', '# disallowed-types = [{ path = "f16" }]\ndisallowed-types = [\n  # { path = "f128" },\n  { path = "f64" }, # { path = "u8" }\n  { path = "hashbrown::HashMap", allow-invalid = true },\n]\ndisallowed-methods = []\n');
  const r = run('--list', toml);
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(r.stdout.trim().split('\n'), ['type f64']);
});

/** A throwaway workspace: package `m` with the given dependency tables, over path crates. */
function workspace(name: string, deps: string, crates: readonly string[]): string {
  const dir = join(scratch, name);
  for (const c of crates) {
    file(`${name}/${c}/Cargo.toml`, `[package]\nname = "${c}"\nversion = "0.1.0"\nedition = "2021"\n\n[lib]\npath = "lib.rs"\n`);
    file(`${name}/${c}/lib.rs`, '');
  }
  file(`${name}/m/Cargo.toml`, `[package]\nname = "m"\nversion = "0.1.0"\nedition = "2021"\n\n[lib]\npath = "lib.rs"\n\n${deps}\n[workspace]\n`);
  file(`${name}/m/lib.rs`, '');
  execFileSync('cargo', ['generate-lockfile', '--offline', '--manifest-path', join(dir, 'm', 'Cargo.toml')], { encoding: 'utf8', stdio: 'pipe' });
  return join(dir, 'm', 'Cargo.toml');
}

const BANS = 'disallowed-types = [\n  { path = "f64" },\n  { path = "hashbrown::HashMap", allow-invalid = true },\n]\ndisallowed-methods = []\n';

test('H: --graph fails while an allow-invalid crate is a dependency (fails if the graph check is off)', () => {
  const manifest = workspace('h', '[dependencies]\nhashbrown = { path = "../hashbrown" }\n', ['hashbrown']);
  const r = run('--graph', manifest, 'm', file('h/clippy.toml', BANS));
  assert.equal(r.status, 1, `${r.stdout}${r.stderr}`);
  assert.match(r.stderr, /marks hashbrown::HashMap allow-invalid, but hashbrown is in m's dependency graph/);
});

test('H, control: --graph passes when no allow-invalid crate is in the graph', () => {
  const manifest = workspace('hc', '[dependencies]\nunrelated = { path = "../unrelated" }\n', ['unrelated']);
  const r = run('--graph', manifest, 'm', file('hc/clippy.toml', BANS));
  assert.equal(r.status, 0, `${r.stdout}${r.stderr}`);
});

test('H: --graph sees a dependency behind a feature (cargo tree --all-features)', () => {
  const manifest = workspace('hf', '[dependencies]\nhashbrown = { path = "../hashbrown", optional = true }\n\n[features]\nfast = ["dep:hashbrown"]\n', ['hashbrown']);
  const r = run('--graph', manifest, 'm', file('hf/clippy.toml', BANS));
  assert.equal(r.status, 1, `${r.stdout}${r.stderr}`);
  assert.match(r.stderr, /but hashbrown is in m's dependency graph/);
});

test('H: --graph sees a dependency of another target (cargo tree --target all)', () => {
  const manifest = workspace('ht', "[target.'cfg(target_arch = \"riscv32\")'.dependencies]\nhashbrown = { path = \"../hashbrown\" }\n", ['hashbrown']);
  const r = run('--graph', manifest, 'm', file('ht/clippy.toml', BANS));
  assert.equal(r.status, 1, `${r.stdout}${r.stderr}`);
  assert.match(r.stderr, /but hashbrown is in m's dependency graph/);
});
