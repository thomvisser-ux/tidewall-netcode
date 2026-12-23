import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { aeadRecords, clientTokenRecords, connectRequestRecords, PROTOCOL_ID, sealedHeaderRecords, sealPacketRecords, tokenRecords } from './categories/wire.ts';
import { primitivesRecords, runsRecords, varintRecords } from './categories/codec.ts';
import { fnvRecords, fxRecords, replayRecords, rngRecords } from './categories/kernels.ts';
import { receiverTraceRecords, reliablePacketRecords, seqDiffRecords } from './categories/reliable.ts';
import { handshakeTraceRecords } from './categories/handshake.ts';
import { arenaHashRecords, arenaInputRecords, arenaStateRecords, arenaWorldRecords } from './categories/arena.ts';
import { lockstepCommitRecords, lockstepConfirmRecords, lockstepInputsRecords, lockstepStateRecords } from './categories/lockstep.ts';
import { replicationApplyRecords, replicationInputRecords, replicationServerRecords, replicationSnapshotRecords, replicationWelcomeRecords } from './categories/replication.ts';
import { asyncChainRecords, asyncDigestRecords, asyncFuzzSeeds, asyncEntryRecords, asyncGenesisRecords, asyncLinkRecords, asyncSessionRecords, asyncSnapshotRecords } from './categories/async.ts';
import { addrSetRecords, blobRecords, cookieRecords, keyscheduleRecords, reliablePacketV2Records, tokenV2Records, challengeRecords, challengeResponseRecords, connectRequestV2Records, cookieReplyRecords, refuseRecords, clientTokenV2Records, counterReconstructRecords, disconnectRecords, PROTOCOL_ID_V2, refusePlaintextRecords, shortHeaderRecords } from './categories/wire-v2.ts';
import { replicationApplyTraceV2Records, replicationApplyV2Records, replicationInputV2Records, replicationSnapshotV2Records, replicationWelcomeV2Records } from './categories/replication-v2.ts';
import { handshakeTraceV2Records } from './categories/handshake-v2-cases.ts';
import { keyPhaseTraceV2Records } from './categories/key-phase-v2-cases.ts';
import { lockstepCommitV2Records, lockstepResyncV2Records } from './categories/lockstep-traces-v2.ts';
import { migrationTraceV2Records } from './categories/migration-v2-cases.ts';
import { receiverTraceV2Records } from './categories/receiver-v2.ts';
import { lockstepConfirmV2Records, lockstepInputsV2Records, lockstepStateV2Records } from './categories/lockstep-v2.ts';
import { fxDigestRecords, type DigestOptions } from './digest.ts';
import { GeneratorError, type RecordSet } from './record.ts';

/**
 * The vector generator (CONTRACTS C8): every category's records, the files under vectors/v1 and
 * manifest.json. The output is a pure function of the reference's code; the only inputs that vary
 * are the provenance fields (the generator's TS commit and the Node version), which the drift
 * comparison leaves out.
 */

export const SCHEMA_VERSION = 1;

export type CategoryClass = 'W' | 'S' | 'B';

/** C8's Categories table: the class and min_count of every category, in its order. */
export const CATEGORIES: readonly { name: string; class: CategoryClass; min_count: number; build: (o: DigestOptions) => RecordSet | Promise<RecordSet> }[] = [
  { name: 'varint', class: 'W', min_count: 64, build: varintRecords },
  { name: 'primitives', class: 'W', min_count: 64, build: primitivesRecords },
  { name: 'aead', class: 'W', min_count: 8, build: aeadRecords },
  { name: 'seq_diff', class: 'W', min_count: 32, build: seqDiffRecords },
  { name: 'sealed_header', class: 'W', min_count: 24, build: sealedHeaderRecords },
  { name: 'seal_packet', class: 'W', min_count: 8, build: sealPacketRecords },
  { name: 'connect_request', class: 'W', min_count: 24, build: connectRequestRecords },
  { name: 'token', class: 'W', min_count: 32, build: tokenRecords },
  { name: 'client_token', class: 'W', min_count: 16, build: clientTokenRecords },
  { name: 'reliable_packet', class: 'W', min_count: 32, build: reliablePacketRecords },
  { name: 'runs', class: 'W', min_count: 32, build: runsRecords },
  { name: 'fx', class: 'W', min_count: 4575, build: fxRecords },
  { name: 'fx_digest', class: 'W', min_count: 9, build: fxDigestRecords },
  { name: 'rng', class: 'W', min_count: 28, build: rngRecords },
  { name: 'fnv', class: 'W', min_count: 16, build: fnvRecords },
  { name: 'replay', class: 'S', min_count: 16, build: replayRecords },
  { name: 'receiver_trace', class: 'S', min_count: 48, build: receiverTraceRecords },
  { name: 'handshake_trace', class: 'S', min_count: 30, build: handshakeTraceRecords },
  // M2-WP1, CONTRACTS erratum C-E33: the arena reference sims.
  { name: 'arena_input', class: 'W', min_count: 257, build: arenaInputRecords },
  { name: 'arena_state', class: 'W', min_count: 24, build: arenaStateRecords },
  { name: 'arena_hash', class: 'S', min_count: 32, build: arenaHashRecords },
  { name: 'arena_world', class: 'S', min_count: 8, build: arenaWorldRecords },
  // M2-WP2, CONTRACTS erratum C-E34: the lockstep model messages and the server's commit trace.
  { name: 'lockstep_state', class: 'W', min_count: 32, build: lockstepStateRecords },
  { name: 'lockstep_inputs', class: 'W', min_count: 32, build: lockstepInputsRecords },
  { name: 'lockstep_confirm', class: 'W', min_count: 32, build: lockstepConfirmRecords },
  { name: 'lockstep_commit', class: 'S', min_count: 16, build: lockstepCommitRecords },
  // M2-WP3, CONTRACTS erratum C-E35: the replication messages, decode-and-apply and the server.
  { name: 'replication_welcome', class: 'W', min_count: 16, build: replicationWelcomeRecords },
  { name: 'replication_input', class: 'W', min_count: 32, build: replicationInputRecords },
  { name: 'replication_snapshot', class: 'W', min_count: 32, build: replicationSnapshotRecords },
  { name: 'replication_apply', class: 'S', min_count: 8, build: replicationApplyRecords },
  { name: 'replication_server', class: 'S', min_count: 8, build: replicationServerRecords },
];

/**
 * The async log's tree (docs/m2/design/async-log.md §6), keyed by its format where C8's is keyed by a
 * protocolId. `min_count` is the larger of 16 and the case list's size (C8v2).
 */
export const ASYNC_FORMAT_VECTORS = 1;
export const ASYNC_CATEGORIES: typeof CATEGORIES = [
  { name: 'async_digest', class: 'W', min_count: 16, build: asyncDigestRecords },
  { name: 'async_genesis', class: 'W', min_count: 33, build: asyncGenesisRecords },
  { name: 'async_entry', class: 'W', min_count: 36, build: asyncEntryRecords },
  { name: 'async_link', class: 'S', min_count: 24, build: asyncLinkRecords },
  { name: 'async_snapshot', class: 'W', min_count: 32, build: asyncSnapshotRecords },
  { name: 'async_chain', class: 'S', min_count: 73, build: asyncChainRecords },
  { name: 'async_session', class: 'S', min_count: 42, build: asyncSessionRecords },
];

/**
 * wire v2's tree (docs/m2/CONTRACTS.md C8v2), keyed by protocolId 0x4d500002, in C8v2's table order.
 * It holds the categories generated so far; the grader (crates/netcore-vectors/src/c8v2.rs) holds the
 * whole table and reports the rest as missing. `min_count` is each category's generated count, which
 * is at least the larger of 16 and its minimum cases (C8v2).
 */
export const V2_CATEGORIES: typeof CATEGORIES = [
  { name: 'keyschedule', class: 'W', min_count: 16, build: keyscheduleRecords },
  { name: 'cookie', class: 'W', min_count: 18, build: cookieRecords },
  { name: 'token_v2', class: 'W', min_count: 20, build: tokenV2Records },
  { name: 'connect_request_v2', class: 'W', min_count: 17, build: connectRequestV2Records },
  { name: 'cookie_reply', class: 'W', min_count: 16, build: cookieReplyRecords },
  { name: 'challenge', class: 'W', min_count: 16, build: challengeRecords },
  { name: 'challenge_response', class: 'W', min_count: 16, build: challengeResponseRecords },
  { name: 'refuse', class: 'W', min_count: 16, build: refuseRecords },
  { name: 'refuse_plaintext', class: 'W', min_count: 23, build: refusePlaintextRecords },
  { name: 'blob', class: 'W', min_count: 19, build: blobRecords },
  { name: 'addr_set', class: 'W', min_count: 24, build: addrSetRecords },
  { name: 'client_token_v2', class: 'W', min_count: 17, build: clientTokenV2Records },
  { name: 'short_header', class: 'W', min_count: 16, build: shortHeaderRecords },
  { name: 'counter_reconstruct', class: 'W', min_count: 16, build: counterReconstructRecords },
  { name: 'reliable_packet_v2', class: 'W', min_count: 34, build: reliablePacketV2Records },
  { name: 'disconnect', class: 'W', min_count: 45, build: disconnectRecords },
  { name: 'lockstep_state_v2', class: 'W', min_count: 19, build: lockstepStateV2Records },
  { name: 'lockstep_inputs_v2', class: 'W', min_count: 17, build: lockstepInputsV2Records },
  { name: 'lockstep_confirm_v2', class: 'W', min_count: 16, build: lockstepConfirmV2Records },
  { name: 'replication_welcome_v2', class: 'W', min_count: 16, build: replicationWelcomeV2Records },
  { name: 'replication_input_v2', class: 'W', min_count: 22, build: replicationInputV2Records },
  { name: 'replication_snapshot_v2', class: 'W', min_count: 16, build: replicationSnapshotV2Records },
  { name: 'replication_apply_v2', class: 'W', min_count: 20, build: replicationApplyV2Records },
  { name: 'receiver_trace_v2', class: 'S', min_count: 32, build: receiverTraceV2Records },
  { name: 'handshake_trace_v2', class: 'S', min_count: 71, build: handshakeTraceV2Records },
  { name: 'key_phase_trace_v2', class: 'S', min_count: 30, build: keyPhaseTraceV2Records },
  { name: 'migration_trace_v2', class: 'S', min_count: 16, build: migrationTraceV2Records },
  { name: 'lockstep_commit_v2', class: 'S', min_count: 16, build: lockstepCommitV2Records },
  { name: 'lockstep_resync_v2', class: 'S', min_count: 17, build: lockstepResyncV2Records },
  { name: 'replication_apply_trace_v2', class: 'S', min_count: 17, build: replicationApplyTraceV2Records },
];

/** ts/ */
export const TS_ROOT = fileURLToPath(new URL('../../../', import.meta.url));
/** The committed vectors: vectors/v1 at the repository root. */
export const VECTORS_DIR = fileURLToPath(new URL('../../../../vectors/v1/', import.meta.url));
/** The committed v2 vectors: vectors/v2 at the repository root. */
export const VECTORS_V2_DIR = fileURLToPath(new URL('../../../../vectors/v2/', import.meta.url));
/** The committed async vectors: vectors/async/f1 at the repository root. */
export const VECTORS_ASYNC_DIR = fileURLToPath(new URL('../../../../vectors/async/f1/', import.meta.url));

export interface ManifestEntry {
  file: string;
  class: CategoryClass;
  count: number;
  min_count: number;
  sha256: string;
}

export interface Manifest {
  schema: number;
  /** One or the other: C8's tree names a protocolId, the async tree its format. */
  protocolId?: number;
  format?: number;
  provenance: { commit: string; node: string };
  categories: Record<string, ManifestEntry>;
}

export const sha256 = (b: Uint8Array | string): string => createHash('sha256').update(b).digest('hex');

/** The commit of the generator's TS (the last commit touching ts/src), suffixed -dirty when ts/src has uncommitted changes. */
export function generatorCommit(): string {
  // Without git's own GIT_*: a hook from a linked worktree exports an absolute GIT_DIR, and with it set git takes ts/ as the work tree's top.
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')));
  const git = (...args: string[]): string => execFileSync('git', args, { cwd: TS_ROOT, env, encoding: 'utf8' }).trim();
  const commit = git('log', '-1', '--format=%H', '--', 'src');
  const dirty = git('status', '--porcelain', '--', 'src') !== '';
  return dirty ? `${commit}-dirty` : commit;
}

export function manifestText(m: Manifest): string {
  return `${JSON.stringify(m, null, 2)}\n`;
}

/** Builds every category, in C8's order. */
export async function buildAll(o: DigestOptions = {}, only?: readonly string[]): Promise<Map<string, RecordSet>> {
  const out = new Map<string, RecordSet>();
  for (const c of CATEGORIES) {
    if (only !== undefined && !only.includes(c.name)) continue;
    const set = await c.build(o);
    if (set.records.length < c.min_count) throw new GeneratorError('unexpected_verdict', `${c.name}: ${set.records.length} records, under min_count ${c.min_count}`);
    out.set(c.name, set);
  }
  return out;
}

/** Writes every category file and manifest.json into `dir` (created if absent); returns the manifest. */
export async function generate(dir: string, o: DigestOptions = {}): Promise<Manifest> {
  const sets = await buildAll(o);
  mkdirSync(dir, { recursive: true });
  const categories: Record<string, ManifestEntry> = {};
  for (const c of CATEGORIES) {
    const set = sets.get(c.name)!;
    const text = Buffer.from(set.text(), 'utf8');
    const file = `${c.name}.jsonl`;
    writeFileSync(join(dir, file), text);
    categories[c.name] = { file, class: c.class, count: set.records.length, min_count: c.min_count, sha256: sha256(text) };
  }
  const manifest: Manifest = { schema: SCHEMA_VERSION, protocolId: PROTOCOL_ID, provenance: { commit: generatorCommit(), node: process.version }, categories };
  writeFileSync(join(dir, 'manifest.json'), manifestText(manifest));
  return manifest;
}

/** Writes wire v2's tree into `dir` (created if absent); returns its manifest. */
export async function generateV2(dir: string): Promise<Manifest> {
  mkdirSync(dir, { recursive: true });
  const categories: Record<string, ManifestEntry> = {};
  for (const c of V2_CATEGORIES) {
    const set = await c.build({});
    if (set.records.length < c.min_count) throw new GeneratorError('unexpected_verdict', `${c.name}: ${set.records.length} records, under min_count ${c.min_count}`);
    const text = Buffer.from(set.text(), 'utf8');
    const file = `${c.name}.jsonl`;
    writeFileSync(join(dir, file), text);
    categories[c.name] = { file, class: c.class, count: set.records.length, min_count: c.min_count, sha256: sha256(text) };
  }
  const manifest: Manifest = { schema: SCHEMA_VERSION, protocolId: PROTOCOL_ID_V2, provenance: { commit: generatorCommit(), node: process.version }, categories };
  writeFileSync(join(dir, 'manifest.json'), manifestText(manifest));
  return manifest;
}

/** Writes the async tree into `dir` (created if absent); returns its manifest. */
export async function generateAsync(dir: string): Promise<Manifest> {
  mkdirSync(dir, { recursive: true });
  const categories: Record<string, ManifestEntry> = {};
  for (const c of ASYNC_CATEGORIES) {
    const set = await c.build({});
    if (set.records.length < c.min_count) throw new GeneratorError('unexpected_verdict', `${c.name}: ${set.records.length} records, under min_count ${c.min_count}`);
    const text = Buffer.from(set.text(), 'utf8');
    const file = `${c.name}.jsonl`;
    writeFileSync(join(dir, file), text);
    categories[c.name] = { file, class: c.class, count: set.records.length, min_count: c.min_count, sha256: sha256(text) };
  }
  const manifest: Manifest = { schema: SCHEMA_VERSION, format: ASYNC_FORMAT_VECTORS, provenance: { commit: generatorCommit(), node: process.version }, categories };
  writeFileSync(join(dir, 'manifest.json'), manifestText(manifest));
  return manifest;
}

/** The async_log fuzz target's committed seeds. */
export const ASYNC_FUZZ_SEEDS_DIR = fileURLToPath(new URL('../../../../fuzz/seeds/async_log/', import.meta.url));

/** Writes the async_log fuzz target's seeds into `dir`, created if absent. */
export function writeAsyncFuzzSeeds(dir: string): void {
  mkdirSync(dir, { recursive: true });
  for (const [name, b] of asyncFuzzSeeds()) writeFileSync(join(dir, name), b);
}

/** The drift comparison for those seeds: the file set and every byte. Returns the differences. */
export function compareAsyncFuzzSeeds(dir: string): string[] {
  const seeds = asyncFuzzSeeds();
  const problems: string[] = [];
  let have: string[] = [];
  try {
    have = readdirSync(dir).sort();
  } catch {
    problems.push(`${dir} cannot be read`);
  }
  const want = [...seeds.keys()].sort();
  if (have.join(',') !== want.join(',')) problems.push(`${dir} holds [${have.join(', ')}], not [${want.join(', ')}]`);
  for (const [name, b] of seeds) {
    if (have.includes(name) && !readFileSync(join(dir, name)).equals(b)) problems.push(`fuzz seed ${name} differs from a fresh generation`);
  }
  return problems;
}

const expectedFiles = (categories: typeof CATEGORIES): readonly string[] => [...categories.map((c) => `${c.name}.jsonl`), 'manifest.json'].sort();

/** The files a vectors directory must hold: every category file and the manifest. */
export const EXPECTED_FILES: readonly string[] = expectedFiles(CATEGORIES);

/**
 * The drift comparison (SPEC §4.10.1): `fresh` (just generated) against `committed`. Every
 * category file byte for byte, the file set, and the manifest without its provenance; plus the
 * committed manifest's digests and counts against the committed bytes. Returns the differences.
 */
export function compare(fresh: string, committed: string, categories: typeof CATEGORIES = CATEGORIES): string[] {
  const problems: string[] = [];
  const files = (d: string): string[] => {
    try {
      return readdirSync(d).sort();
    } catch {
      return [];
    }
  };
  const have = files(committed);
  const expected = expectedFiles(categories);
  if (have.join(',') !== expected.join(',')) problems.push(`${committed} holds [${have.join(', ')}], not [${expected.join(', ')}]`);
  for (const c of categories) {
    const file = `${c.name}.jsonl`;
    if (!have.includes(file)) continue;
    const a = readFileSync(join(fresh, file));
    const b = readFileSync(join(committed, file));
    if (!a.equals(b)) problems.push(`${file} differs from a fresh generation (${firstDifference(a.toString('utf8'), b.toString('utf8'))})`);
  }
  if (have.includes('manifest.json')) {
    const strip = (m: Manifest): Omit<Manifest, 'provenance'> => {
      const { provenance: _, ...rest } = m;
      return rest;
    };
    const fm = JSON.parse(readFileSync(join(fresh, 'manifest.json'), 'utf8')) as Manifest;
    const cm = JSON.parse(readFileSync(join(committed, 'manifest.json'), 'utf8')) as Manifest;
    if (JSON.stringify(strip(fm)) !== JSON.stringify(strip(cm))) problems.push('manifest.json differs from a fresh generation outside its provenance');
    if (typeof cm.provenance?.commit !== 'string' || typeof cm.provenance?.node !== 'string') problems.push('manifest.json has no provenance commit and node');
    for (const c of categories) {
      const e = cm.categories?.[c.name];
      if (e === undefined) {
        problems.push(`manifest.json has no entry for ${c.name}`);
        continue;
      }
      const file = join(committed, e.file);
      let bytes: Buffer;
      try {
        bytes = readFileSync(file);
      } catch {
        problems.push(`manifest.json names ${e.file}, which is missing`);
        continue;
      }
      if (sha256(bytes) !== e.sha256) problems.push(`manifest.json's sha256 for ${e.file} is not the committed bytes' digest`);
      const lines = bytes.toString('utf8').split('\n');
      if (lines.at(-1) !== '' || lines.slice(0, -1).length !== e.count) problems.push(`manifest.json's count for ${e.file} is not its line count`);
      if (e.min_count !== c.min_count || e.class !== c.class) problems.push(`manifest.json's class or min_count for ${c.name} is not C8's`);
    }
  }
  return problems;
}

function firstDifference(a: string, b: string): string {
  const la = a.split('\n');
  const lb = b.split('\n');
  for (let i = 0; i < Math.max(la.length, lb.length); i++) {
    if (la[i] !== lb[i]) return `first at line ${i + 1}`;
  }
  return 'same text';
}
