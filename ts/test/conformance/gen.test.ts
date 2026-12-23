import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { describe, test } from 'node:test';
import { ByteReader, ProtocolError } from '../../src/core/bytes.ts';
import { fnv1a32 } from '../../src/core/hash.ts';
import { rngNext, type RngState } from '../../src/core/rng.ts';
import { decodeReliablePacket } from '../../src/net/reliable.ts';
import { seal } from '../../src/security/crypto.ts';
import { RFC8439_282 } from '../../src/conformance/gen/categories/wire.ts';
import { anchorMatches, evaluate, loadAllowLists } from '../../src/conformance/gen/coverage.ts';
import { buildAll, CATEGORIES, compare, generatorCommit, VECTORS_DIR, type Manifest } from '../../src/conformance/gen/generate.ts';
import { hex, unhex, type VectorRecord } from '../../src/conformance/gen/record.ts';
import { dataPlaintext, varU, varUPadded } from '../../src/conformance/gen/synth.ts';

/**
 * The vector generator (WP7, CONTRACTS C8): its anchors against published values, the committed
 * vectors against C8's table and minimum cases, the drift comparison and the coverage gate's logic,
 * each with a control that must fail.
 */

const read = (cat: string): VectorRecord[] =>
  readFileSync(join(VECTORS_DIR, `${cat}.jsonl`), 'utf8')
    .split('\n')
    .filter((l) => l !== '')
    .map((l) => JSON.parse(l) as VectorRecord);

describe('generator anchors', () => {
  test('RFC 8439 §2.8.2: the AEAD anchor is the RFC ciphertext and tag', () => {
    const r = RFC8439_282;
    const expected =
      'd31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116' +
      '1ae10b594f09e26a7e902ecbd0600691';
    assert.equal(hex(seal(r.key, r.nonce, r.aad, r.plaintext)), expected);
    const anchor = read('aead').find((x) => x.case === 'aead-rfc8439-2.8.2-seal');
    assert.deepEqual(anchor?.out, { bytes: expected });
  });

  test('xoshiro128** reference output from state [1, 2, 3, 4] (rng-b)', () => {
    const s: RngState = [1, 2, 3, 4];
    const values = Array.from({ length: 10 }, () => rngNext(s));
    const published = [11520, 0, 5927040, 70819200, 2031721883, 1637235492, 1287239034, 3734860849, 3729100597, 4258142804];
    assert.deepEqual(values, published);
    assert.deepEqual(read('rng').find((x) => x.case === 'rng-b')?.out, { values: published });
  });

  test('FNV-1a published values (fnv-a)', () => {
    const enc = new TextEncoder();
    assert.equal(fnv1a32(enc.encode('')), 0x811c9dc5);
    assert.equal(fnv1a32(enc.encode('a')), 0xe40c292c);
    assert.equal(fnv1a32(enc.encode('foobar')), 0xbf9cf968);
    const a = read('fnv').filter((x) => x.case.startsWith('fnv-a-'));
    assert.deepEqual(
      a.map((x) => x.out),
      [{ h: 0x811c9dc5 }, { h: 0xe40c292c }, { h: 0xbf9cf968 }],
    );
  });

  test('fx_digest: the TS kernels agree with the Rust digests (WP2)', () => {
    const rust: Record<string, string> = {
      abs: '4126742e6fea8beaaed76c46029481a2aa1feceeed73fd5510e535b22cf8d665',
      from_int: '7067523d8e943e8a0d0092b66a1614cedd788c7b10883b96ff4b957b624b0fb0',
      neg: '5981f7aa875d8e210ef93ebc874d1a0c4d64d9897a88ed6b30b3dc9b4efe01dc',
      to_int: 'af9659e50c954efe72a65b64645b7fd881217517b4c63fcfd75b0c35d332d976',
      sqrt: 'bfc4698cf1f4e0808f0a44aaa947252f547c957b5d3fb0a6f010db66b0b515be',
      mul: '9d1d3275739d7cd76c49a272d3dc43ffc4e3753af5385d763348611647bd18d5',
      div: '7a6844b7bd30c1ee6539f4a3371272bf757dc9aa87d58e7e245f916ca7ada30d',
      ratio: '5827214c8f171f557da5d001b5117ba8c04b9f33999bf009add938c2eb3c5f17',
      clamp: 'c722488f6fc23b891dd1aee4dbb1292935d4492ed046a4082f7ba9dd31a47104',
    };
    const recs = read('fx_digest');
    assert.equal(recs.length, 9);
    for (const r of recs) assert.deepEqual(r.out, { sha256: rust[(r.in as { op: string }).op] }, r.case);
  });
});

/** C8's lettered minimum cases, by prefix and letter. */
const LETTERED: Record<string, { prefix: string; letters: string }> = {
  receiver_trace: { prefix: 'rx', letters: 'abcdefghijklmnop' },
  handshake_trace: { prefix: 'hs', letters: 'abcdefghijklmno' },
  replay: { prefix: 'replay', letters: 'abc' },
  seal_packet: { prefix: 'seal', letters: 'ab' },
  token: { prefix: 'token', letters: 'ab' },
  rng: { prefix: 'rng', letters: 'abcd' },
  fnv: { prefix: 'fnv', letters: 'ab' },
  runs: { prefix: 'runs', letters: 'abcde' },
  arena_hash: { prefix: 'ah', letters: 'abcd' },
  lockstep_commit: { prefix: 'lc', letters: 'abcdefg' },
};

describe('committed vectors (vectors/v1)', () => {
  test('every category at its min_count, with unique case names', () => {
    for (const c of CATEGORIES) {
      const recs = read(c.name);
      assert.ok(recs.length >= c.min_count, `${c.name}: ${recs.length} < ${c.min_count}`);
      assert.equal(new Set(recs.map((r) => r.case)).size, recs.length, `${c.name}: repeated case names`);
    }
  });

  test('every lettered minimum case, alone or numbered 1..N without a gap', () => {
    for (const [cat, { prefix, letters }] of Object.entries(LETTERED)) {
      const names = read(cat).map((r) => r.case);
      for (const l of letters) {
        const base = `${prefix}-${l}`;
        const numbered = names
          .filter((n) => n.startsWith(`${base}-`))
          .map((n) => Number(n.slice(base.length + 1)))
          .sort((a, b) => a - b);
        const alone = names.includes(base);
        assert.ok(alone !== numbered.length > 0, `${cat}: ${base} must appear alone or numbered, not both or neither`);
        assert.deepEqual(numbered, Array.from({ length: numbered.length }, (_, i) => i + 1), `${cat}: ${base}-N runs 1..N`);
      }
    }
  });

  test('every decoder category holds a reject per reachable failure class (labelled in its notes)', () => {
    const classes: Record<string, string[]> = {
      varint: ['truncated', 'non-canonical varint', 'out of range'],
      primitives: ['truncated', 'non-canonical varint', 'out of range', 'over a field maximum'],
      connect_request: ['truncated', 'non-canonical varint', 'out of range', 'over a field maximum', 'trailing bytes'],
      token: ['truncated', 'non-canonical varint', 'out of range', 'over a field maximum', 'trailing bytes'],
      client_token: ['truncated', 'non-canonical varint', 'out of range', 'over a field maximum', 'trailing bytes'],
      reliable_packet: ['truncated', 'non-canonical varint', 'out of range', 'over a field maximum'],
      runs: ['truncated', 'non-canonical varint', 'out of range'],
      arena_input: ['truncated', 'out of range'],
      arena_state: ['truncated', 'non-canonical varint', 'out of range', 'over a field maximum'],
      lockstep_state: ['truncated', 'non-canonical varint', 'out of range', 'over a field maximum', 'trailing bytes'],
      lockstep_inputs: ['truncated', 'non-canonical varint', 'out of range', 'over a field maximum', 'trailing bytes'],
      lockstep_confirm: ['truncated', 'non-canonical varint', 'out of range', 'over a field maximum', 'trailing bytes'],
      replication_welcome: ['truncated', 'non-canonical varint', 'out of range', 'trailing bytes', 'unexpected type'],
      replication_input: ['truncated', 'non-canonical varint', 'out of range', 'over a field maximum', 'trailing bytes', 'unexpected type', 'ack beyond tick'],
      replication_snapshot: ['truncated', 'non-canonical varint', 'out of range', 'over a field maximum', 'trailing bytes', 'unexpected type', 'unknown entity type', 'unknown entity', 'field mask'],
    };
    for (const [cat, want] of Object.entries(classes)) {
      const notes = read(cat)
        .filter((r) => r.out === 'reject')
        .map((r) => r.note ?? '');
      for (const w of want) assert.ok(notes.some((n) => n.startsWith(w)), `${cat}: no reject labelled "${w}"`);
    }
  });

  test('ts_only rows: non-int32 kernel operands, int bounds 0 and 2^32, non-u32 seeds', () => {
    const fx = read('fx').filter((r) => r.ts_only === true);
    assert.ok(fx.length > 0 && fx.every((r) => r.out === 'fault'));
    const rng = read('rng').filter((r) => r.ts_only === true);
    const ins = rng.map((r) => r.in as { op: string; bound?: number; seed?: number });
    assert.deepEqual(ins.filter((i) => i.op === 'int').map((i) => i.bound), [0, 2 ** 32]);
    assert.deepEqual(ins.filter((i) => i.op === 'seed').map((i) => i.seed), [-1, 2 ** 32, 0.5]);
  });

  test('the cheap categories regenerate byte for byte (fx_digest: vectors:check)', async () => {
    const sets = await buildAll({}, CATEGORIES.map((c) => c.name).filter((n) => n !== 'fx_digest'));
    for (const [name, set] of sets) assert.equal(set.text(), readFileSync(join(VECTORS_DIR, `${name}.jsonl`), 'utf8'), `${name} drifted`);
  });

  test('the committed manifest matches the committed bytes', () => {
    assert.deepEqual(compare(VECTORS_DIR, VECTORS_DIR), []);
    const m = JSON.parse(readFileSync(join(VECTORS_DIR, 'manifest.json'), 'utf8')) as Manifest;
    assert.equal(m.schema, 1);
    assert.equal(m.protocolId, 0x4d500001);
    assert.match(m.provenance.commit, /^[0-9a-f]{40}$/, 'generated from a committed generator');
  });

  test("a hook's exported GIT_* does not reach the provenance's git calls", () => {
    // A pre-push from a linked worktree exports an absolute GIT_DIR; with it set, git took ts/ as
    // the work tree's top and the provenance read an old commit, -dirty. These name a scratch
    // directory, so a regression fails here and cannot touch the real repo.
    const scratch = mkdtempSync(join(tmpdir(), 'generator-commit-'));
    const hook = { GIT_DIR: scratch, GIT_WORK_TREE: scratch, GIT_INDEX_FILE: join(scratch, 'index') };
    const saved = Object.keys(hook).map((k) => [k, process.env[k]] as const);
    try {
      for (const k of Object.keys(hook)) delete process.env[k];
      const clean = generatorCommit();
      Object.assign(process.env, hook);
      assert.equal(generatorCommit(), clean);
    } finally {
      for (const [k, v] of saved) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
      rmSync(scratch, { recursive: true, force: true });
    }
  });
});

describe('drift comparison', () => {
  test('a changed byte is drift; a changed provenance is not (controls)', () => {
    const dir = mkdtempSync(join(tmpdir(), 'netcore-gen-test-'));
    try {
      cpSync(VECTORS_DIR, dir, { recursive: true });
      const m = JSON.parse(readFileSync(join(dir, 'manifest.json'), 'utf8')) as Manifest;
      writeFileSync(join(dir, 'manifest.json'), `${JSON.stringify({ ...m, provenance: { commit: '0'.repeat(40), node: 'v0' } }, null, 2)}\n`);
      assert.deepEqual(compare(VECTORS_DIR, dir), []);
      const file = join(dir, 'seq_diff.jsonl');
      const text = readFileSync(file, 'utf8');
      writeFileSync(file, text.replace('"d":0', '"d":1'));
      const problems = compare(VECTORS_DIR, dir);
      assert.ok(problems.some((p) => p.startsWith('seq_diff.jsonl differs')));
      assert.ok(problems.some((p) => p.includes("sha256 for seq_diff.jsonl")));
      rmSync(join(dir, 'fnv.jsonl'));
      assert.ok(compare(VECTORS_DIR, dir).some((p) => p.includes('holds [')));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('packet synthesizer', () => {
  test('a padded varint is non-canonical to the reference reader; the canonical one reads back', () => {
    assert.equal(new ByteReader(varU(300)).varU(), 300);
    assert.throws(() => new ByteReader(varUPadded(300, 1)).varU(), ProtocolError);
    assert.deepEqual(Array.from(varUPadded(1, 2)), [0x81, 0x80, 0x00]);
  });

  test('a Data plaintext in wire order, shapes the reference never emits included', () => {
    const p = dataPlaintext(0x0102, 0x0304, 0x05060708, [
      { k: 'u', b: unhex('aa') },
      { k: 'F', id: 9, b: unhex('bb') },
      { k: 'f', id: 8, b: unhex('cc') },
    ]);
    assert.equal(hex(p), '0201040308070605' + '0001aa' + '020901bb' + '010801cc');
    const d = decodeReliablePacket(p);
    assert.deepEqual([d.seq, d.ack, d.ackBits], [0x0102, 0x0304, 0x05060708]);
    assert.deepEqual(
      d.messages.map((m) => m.kind),
      ['unreliable', 'fragment', 'fragment'],
    );
  });
});

describe('coverage gate logic', () => {
  const file = 'src/core/hash.ts';
  const src = readFileSync(fileURLToPath(new URL(`../../${file}`, import.meta.url)), 'utf8');
  const url = pathToFileURL(fileURLToPath(new URL(`../../${file}`, import.meta.url))).href;
  /** A run over `text` (the module's source, possibly edited): the loop body's range has `count`. */
  const scriptOf = (text: string, count: number) => {
    const fnStart = text.indexOf('function fnv1a32(');
    const body = text.indexOf('h ^= data');
    return [
      {
        url,
        functions: [
          { functionName: '', isBlockCoverage: true, ranges: [{ startOffset: 0, endOffset: text.length, count: 1 }] },
          { functionName: 'fnv1a32', isBlockCoverage: true, ranges: [{ startOffset: fnStart, endOffset: text.length - 1, count: 1 }, { startOffset: body, endOffset: body + 40, count }] },
        ],
      },
    ];
  };
  const script = (count: number) => scriptOf(src, count);
  const source = (text: string) => (f: string) => {
    assert.equal(f, file);
    return text;
  };
  const entry = { file, anchor: 'h ^= data[i]!;', reason: 'test' };
  const scope = [{ file, whole: true as const, exclude: [] }];
  const list = (entries: object[]) => [{ class: 'unreachable', description: '', entries: entries as (typeof entry)[] }];
  const codes = (r: { problems: { code: string }[] }) => r.problems.map((p) => p.code);

  test('a covered module passes', () => {
    const r = evaluate(script(5), scope, list([]));
    assert.deepEqual([r.failures, r.problems], [[], []]);
    assert.deepEqual(r.modules[0], { file, branches: 3, covered: 3, allowPolicy: 0, allowUnreachable: 0 });
  });

  test('an uncovered branch fails unless allowlisted: deleting the entry fails the gate (the control)', () => {
    assert.equal(evaluate(script(0), scope, list([])).failures.length, 1);
    const r = evaluate(script(0), scope, list([entry]));
    assert.deepEqual([r.failures, r.problems], [[], []]);
    assert.equal(r.modules[0]!.allowUnreachable, 1);
  });

  test('moving the anchored code down a few lines, or re-indenting it, keeps the entry passing', () => {
    const moved = src.replace('export function fnv1a32(', '\n\n\n// a comment pushing the function down\nexport function fnv1a32(');
    assert.notEqual(moved, src);
    const r = evaluate(scriptOf(moved, 0), scope, list([entry]), source(moved));
    assert.deepEqual([r.failures, r.problems], [[], []]);
    assert.equal(r.modules[0]!.allowUnreachable, 1);
    const reindented = moved.replace('    h ^= data[i]!;', '\n        h ^= data[i]!;');
    assert.notEqual(reindented, moved);
    const multiLine = { ...entry, anchor: 'i < data.length; i++) { h ^= data[i]!;' };
    const r2 = evaluate(scriptOf(reindented, 0), scope, list([multiLine]), source(reindented));
    assert.deepEqual([r2.failures, r2.problems], [[], []]);
  });

  test('an edited anchor fails the gate, naming the entry, and its branch is reported uncovered', () => {
    const edited = src.replace('h ^= data[i]!;', 'h ^= data[i] ?? 0;');
    assert.notEqual(edited, src);
    const r = evaluate(scriptOf(edited, 0), scope, list([entry]), source(edited));
    assert.deepEqual(codes(r), ['allow_anchor_missing']);
    assert.match(r.problems[0]!.message, /src\/core\/hash\.ts: the unreachable entry "h \^= data\[i\]!;" occurs nowhere/);
    assert.equal(r.failures.length, 1);
    // The same entry, its anchor edited in the allowlist instead.
    assert.deepEqual(codes(evaluate(script(0), scope, list([{ ...entry, anchor: 'h ^= data[j]!;' }]))), ['allow_anchor_missing']);
  });

  test('an anchor that matches more than once, holds two branches, or shares a branch fails the gate', () => {
    assert.deepEqual(codes(evaluate(script(0), scope, list([{ ...entry, anchor: 'data' }]))), ['allow_anchor_ambiguous']);
    const body = src.indexOf('h ^= data');
    const imul = src.indexOf('h = Math.imul');
    const two = [{ url, functions: [{ functionName: '', isBlockCoverage: true, ranges: [{ startOffset: 0, endOffset: src.length, count: 1 }, { startOffset: body, endOffset: body + 14, count: 0 }, { startOffset: imul, endOffset: imul + 30, count: 0 }] }] }];
    const both = evaluate(two, scope, list([{ ...entry, anchor: 'h ^= data[i]!; h = Math.imul(' }]));
    assert.deepEqual(codes(both), ['allow_branch_ambiguous']);
    assert.equal(both.failures.length, 2);
    const dup = evaluate(script(0), scope, list([entry, { ...entry, anchor: 'i++) { h ^= data' }]));
    assert.deepEqual(codes(dup), ['allow_duplicate']);
  });

  test('a stale entry, a missing reason, a malformed or unmeasured entry, a bad scope anchor and an unloaded module are problems', () => {
    assert.deepEqual(codes(evaluate(script(5), scope, list([entry]))), ['allow_stale']);
    assert.deepEqual(codes(evaluate(script(0), scope, list([{ ...entry, reason: ' ' }]))), ['allow_no_reason']);
    // A line-keyed entry (the old format) has no anchor.
    const oldStyle = { file, line: 9, column: 5, snippet: 'h ^= data[i]!;', reason: 'test' };
    assert.deepEqual(codes(evaluate(script(0), scope, list([oldStyle]))).sort(), ['allow_malformed']);
    assert.deepEqual(codes(evaluate(script(0), scope, list([{ ...entry, anchor: '  ' }]))), ['allow_malformed']);
    assert.deepEqual(codes(evaluate(script(5), scope, list([{ ...entry, file: 'src/core/rng.ts' }]))), ['allow_file_unmeasured']);
    assert.deepEqual(codes(evaluate(script(5), [{ file, functions: ['function nothing('] }], list([]))), ['scope_anchor_count', 'scope_empty']);
    assert.deepEqual(codes(evaluate([], scope, list([entry]))), ['module_not_loaded', 'allow_file_unmeasured']);
  });

  test('a text exclusion removes the ranges inside it; one that holds no branch is a problem', () => {
    const body = src.indexOf('h ^= data');
    const text = src.slice(body, body + 40);
    const r = evaluate(script(0), [{ file, functions: ['function fnv1a32('], exclude: [{ text, reason: 'test' }] }], list([]));
    assert.deepEqual([r.failures, r.problems], [[], []]);
    assert.deepEqual(r.modules[0], { file, branches: 1, covered: 1, allowPolicy: 0, allowUnreachable: 0 });
    const stale = evaluate(script(5), [{ file, whole: true as const, exclude: [{ text: 'export function', reason: 'test' }] }], list([]));
    assert.deepEqual(codes(stale), ['exclusion_stale']);
  });

  test('a function scope counts only its own ranges', () => {
    const r = evaluate(script(0), [{ file, functions: ['function fnv1a32('] }], list([entry]));
    assert.deepEqual(r.modules[0], { file, branches: 2, covered: 1, allowPolicy: 0, allowUnreachable: 1 });
  });

  test('anchor matching: whitespace runs match any whitespace run, regex metacharacters are literal', () => {
    assert.deepEqual(anchorMatches('a(b)  c\n\td', 'a(b) c d'), [[0, 10]]);
    assert.deepEqual(anchorMatches('a.b axb', 'a.b'), [[0, 3]]);
    assert.deepEqual(anchorMatches('x x', 'x'), [[0, 1], [2, 3]]);
    assert.deepEqual(anchorMatches('abc', ' '), []);
  });

  test('every committed allowlist entry is anchor-keyed, with a reason (the committed format)', () => {
    for (const l of loadAllowLists()) {
      for (const e of l.entries) {
        assert.deepEqual(Object.keys(e).sort(), ['anchor', 'file', 'reason'], JSON.stringify(e));
        assert.equal(anchorMatches(readFileSync(fileURLToPath(new URL(`../../${e.file}`, import.meta.url)), 'utf8'), e.anchor).length, 1, e.anchor);
      }
    }
  });
});

describe('CLI', () => {
  test('--omit-case never writes into the committed vectors (usage, exit 2)', () => {
    const cli = fileURLToPath(new URL('../../src/conformance/gen/cli.ts', import.meta.url));
    const r = spawnSync(process.execPath, [cli, 'gen', '--omit-case', 'hs-l'], { encoding: 'utf8' });
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /never writes into the committed vectors/);
    assert.equal(spawnSync(process.execPath, [cli, 'nonsense'], { encoding: 'utf8' }).status, 2);
  });
});
