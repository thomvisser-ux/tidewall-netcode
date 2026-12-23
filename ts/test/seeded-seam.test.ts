import assert from 'node:assert/strict';
import nodeCrypto from 'node:crypto';
import { cpSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { join, relative } from 'node:path';
import { describe, mock, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { rngNext, rngSeed } from '../src/core/rng.ts';
import { ByteStreamEntropy, osEntropy } from '../src/security/entropy.ts';
import { SeededTestEntropy, TestEntropyError, issueConnectTokenForTest, testKey } from '../src/security/test-seam.ts';
import { TokenIssueError, issueConnectToken, type ConnectToken } from '../src/security/token.ts';
import { isMintedPolicy, mintProductionPolicy } from '../src/net/test-hooks-v2.ts';
import { PROCESS_LOADERS, guardSeam, type GuardRule } from './seam-guard.ts';

const TS_ROOT = fileURLToPath(new URL('..', import.meta.url)).replace(/[\\/]$/, '');
const PROBES = fileURLToPath(new URL('./seam-probes/', import.meta.url));

/**
 * The verification pass's probes, kept verbatim
 * in test/seam-probes/: each loads the seam from a module under src/ when planted at
 * src/net/zz-<name>.ts. These reach it through an import the compiler can resolve, or one it
 * cannot (and the runtime may).
 */
const RESOLUTION_PROBES = [
  'e01-stringname',
  'e02-comment-before-spec',
  'e03-unicode-escape',
  'e04-percent',
  'e05-case',
  'e08-outside-src',
  'e09-file-url',
  'e10-query',
  'e11-dotdot-src',
  'e12-backslash',
  'e14-tokenissue-dotdot',
  'd2-namespace-computed',
  'd3-leading-block-comment',
  'd4-continuation-star',
  'e16-conformance-relay',
];

/**
 * Review S-seam-1's relays of the mint, each appended to a module the guard lets import it, with the
 * rule that refuses it: a plant must fail the whole guard, and pass with its rule switched off (the
 * positive control that the probe reaches that rule and not some other).
 */
const MINT_RELAY_PLANTS: { file: string; text: string; rule: GuardRule }[] = [
  // The review's local relay: no new edge, one line.
  { file: 'src/net/reference-policy-v2.ts', text: 'export { mintPolicy };\n', rule: 'mint-calls' },
  { file: 'src/net/server-v2.ts', text: 'export const relayAttach = attachTestHooks;\n', rule: 'mint-calls' },
  // A wrapper calls it, so only the name rule stops the production builder minting any policy.
  { file: 'src/net/policy-v2.ts', text: "import { mintPolicy } from './test-hooks-v2.ts';\nexport const mintAny = <T extends object>(p: T): T => mintPolicy(p);\n", rule: 'mint-names' },
  // The read-only facade passing the mint on.
  { file: 'src/net/test-hooks-read-v2.ts', text: "export { mintPolicy } from './test-hooks-v2.ts';\n", rule: 'mint-names' },
];

/**
 * The .ts files under `<root>/src/` as the file system lists them, in the guard's form (forward slashes,
 * case-folded where the file system folds case): the denominator, read by another instrument than the
 * compiler's program.
 */
function tsOnDisk(root: string): string[] {
  const fold = process.platform === 'win32' || process.platform === 'darwin';
  return readdirSync(join(root, 'src'), { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile() && e.name.endsWith('.ts'))
    .map((e) => relative(root, join(e.parentPath, e.name)).split('\\').join('/'))
    .map((f) => (fold ? f.toLowerCase() : f))
    .sort();
}

/**
 * Review S-seam-2's plants: a .js relay with the .d.ts the checker resolves its import to (the trio), and
 * a .ts file under src/ that the tsconfig leaves out of the program. Each passes with `files-on-disk` off.
 */
const FILE_PLANTS: { file: string; probe: string }[] = [
  { file: 'src/net/zz-e17-js-relay.ts', probe: 'e17-js-relay.ts.txt' },
  { file: 'src/net/zz-e17-js-relay-shim.d.ts', probe: 'e17-js-relay-shim.d.ts.txt' },
  { file: 'src/net/zz-e17-js-relay-shim.js', probe: 'e17-js-relay-shim.js.txt' },
  { file: 'src/net/zz-e18-excluded.ts', probe: 'e16-conformance-relay.ts.txt' },
];

/** A copy of src/ and the tsconfig under node_modules/.cache, with every probe planted. */
function seamFixture(tag = 'probes'): string {
  const dir = join(TS_ROOT, 'node_modules', '.cache', `seam-guard-${tag}-${process.pid}`);
  rmSync(dir, { recursive: true, force: true });
  cpSync(join(TS_ROOT, 'src'), join(dir, 'src'), { recursive: true });
  const config = JSON.parse(readFileSync(join(TS_ROOT, 'tsconfig.json'), 'utf8')) as { include: string[] };
  config.include = ['src', 'examples'];
  writeFileSync(join(dir, 'tsconfig.json'), JSON.stringify(config));
  mkdirSync(join(dir, 'examples'));
  // The arena games the vector generator imports (the guard's one allowed edge out of src/).
  for (const game of ['arena-lockstep.ts', 'arena-replicated.ts', 'tictactoe.ts']) {
    cpSync(join(TS_ROOT, 'examples', game), join(dir, 'examples', game));
  }
  writeFileSync(join(dir, 'examples', 'zz-relay.ts'), readFileSync(join(PROBES, 'zz-relay.ts.txt')));
  for (const probe of [...RESOLUTION_PROBES, ...LOADER_PROBES]) {
    writeFileSync(join(dir, 'src', 'net', `zz-${probe}.ts`), readFileSync(join(PROBES, `${probe}.ts.txt`)));
  }
  writeFileSync(join(dir, 'src', 'net', 'zz-quoted.ts'), QUOTED);
  return dir;
}

/** The probes that reach the seam through a dynamic loader instead (the AST ban's controls). */
const LOADER_PROBES = ['e06-createRequire', 'e07-dyn-comment', 'e13-function-ctor', 'e15-getBuiltin', 'd5-computed-dynamic', 'e19-worker', 'e20-spawn'];

/** A module that quotes every banned loader, only in a comment and a string: it must pass. */
const QUOTED = `// createRequire(import.meta.url), process.getBuiltinModule('node:module'), eval, new Function, require('x')
/* import('../security/test-seam.ts') */
// import { Worker } from 'node:worker_threads'; import { spawn } from 'child_process'; import vm from 'vm';
// process.binding('spawn_sync'), process.dlopen(m, f), process.execve(p), process._linkedBinding(x); declare module 'data:x' {}
export const quoted = "createRequire getBuiltinModule eval Function require import('../security/test-seam.ts')";
export const builtins = "import { Worker } from 'node:worker_threads'; from 'node:child_process'; from 'vm'; from 'module'";
`;

/**
 * The seedable token and key randomness seam (docs/m2/PLAN.md M2-WP4, TS half; M2PREP-P3):
 * production draws only from node:crypto, and the seeded source is test-only and refuses every
 * misuse loudly. The byte-identical harness replay is test/dst-replay.test.ts.
 */

const options = { protocolId: 1, serverKey: new Uint8Array(32), clientId: 7, address: new Uint8Array([1]), nowMs: 1_700_000_000_000, ttlSeconds: 30 };

const isSeam = (code: string) => (e: unknown) => e instanceof TestEntropyError && e.code === code;

/** Counts node:crypto randomBytes calls while `fn` runs (the tokens.test.ts spy). */
function randomBytesCalls(fn: () => void): number {
  const calls = mock.method(nodeCrypto, 'randomBytes');
  syncBuiltinESMExports();
  try {
    fn();
    return calls.mock.callCount();
  } finally {
    calls.mock.restore();
    syncBuiltinESMExports();
  }
}

describe('SeededTestEntropy', () => {
  test('its bytes are the stream words little-endian, each fill on a fresh word (as Rust StreamEntropy)', () => {
    const rng = rngSeed(9);
    const words = [rngNext(rng), rngNext(rng), rngNext(rng)];
    const le = (w: number) => [w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, w >>> 24];
    const e = new SeededTestEntropy(9);
    const six = new Uint8Array(6);
    const four = new Uint8Array(4);
    e.fill(six);
    e.fill(four);
    assert.deepEqual([...six], [...le(words[0]!), ...le(words[1]!).slice(0, 2)]);
    assert.deepEqual([...four], le(words[2]!), 'the next fill starts on a fresh word');
  });

  test('a seed that is not a u32 is refused', () => {
    for (const seed of [-1, 0x100000000, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      assert.throws(() => new SeededTestEntropy(seed), isSeam('invalid_seed'), String(seed));
    }
    assert.doesNotThrow(() => new SeededTestEntropy(0xffffffff));
  });

  test('the brand check accepts only a constructed instance, never a look-alike', () => {
    assert.equal(SeededTestEntropy.is(new SeededTestEntropy(1)), true);
    for (const fake of [osEntropy, new ByteStreamEntropy(new Uint8Array(76)), { fill() {} }, Object.create(SeededTestEntropy.prototype), null, undefined, 1]) {
      assert.equal(SeededTestEntropy.is(fake), false, String(fake));
    }
  });
});

describe('the token and key seam', () => {
  test('production issueConnectToken still draws its keys and nonce from node:crypto', () => {
    let a: ConnectToken | undefined;
    assert.equal(
      randomBytesCalls(() => (a = issueConnectToken(options))),
      3,
    );
    const b = issueConnectToken(options);
    assert.notDeepEqual(a!.clientToServerKey, b.clientToServerKey);
    assert.notDeepEqual(a!.nonce, b.nonce);
  });

  test('production refuses an entropy option, before any draw, rather than ignore it', () => {
    for (const entropy of [new SeededTestEntropy(1), osEntropy, undefined]) {
      assert.equal(
        randomBytesCalls(() =>
          assert.throws(
            () => issueConnectToken({ ...options, entropy } as never),
            (e: unknown) => e instanceof TokenIssueError && e.code === 'entropy_option_refused',
          ),
        ),
        0,
      );
    }
  });

  test('the test-only entry points refuse any source but a SeededTestEntropy, before drawing', () => {
    const bytes = new ByteStreamEntropy(new Uint8Array(1024));
    for (const source of [osEntropy, bytes, { fill() {} }, Object.create(SeededTestEntropy.prototype), undefined]) {
      const calls = randomBytesCalls(() => {
        assert.throws(() => issueConnectTokenForTest(options, source as never), isSeam('not_seeded_test_entropy'));
        assert.throws(() => testKey(source as never), isSeam('not_seeded_test_entropy'));
      });
      assert.equal(calls, 0, 'no fallback to node:crypto');
    }
    assert.equal(bytes.remaining, 1024, 'nothing was drawn from the refused source');
  });

  test('a seeded token is one 76-byte draw (nonce, c2s, s2c) after every refusal, and never touches node:crypto', () => {
    const draw = new Uint8Array(76);
    new SeededTestEntropy(5).fill(draw);
    const source = new SeededTestEntropy(5);
    // A refused issue draws nothing: the next token is a fresh source's first.
    assert.throws(() => issueConnectTokenForTest({ ...options, ttlSeconds: 0 }, source), TokenIssueError);
    let t: ConnectToken | undefined;
    assert.equal(
      randomBytesCalls(() => (t = issueConnectTokenForTest(options, source))),
      0,
    );
    assert.deepEqual(t!.nonce, draw.slice(0, 12));
    assert.deepEqual(t!.clientToServerKey, draw.slice(12, 44));
    assert.deepEqual(t!.serverToClientKey, draw.slice(44, 76));
    assert.deepEqual(issueConnectTokenForTest(options, new SeededTestEntropy(5)), t);
    assert.notDeepEqual(issueConnectTokenForTest(options, new SeededTestEntropy(6)).nonce, t!.nonce);
    assert.deepEqual(testKey(new SeededTestEntropy(5)), draw.slice(0, 32));
  });

  test('no module under src/ reaches the test-only seam: every import resolved by the compiler', () => {
    const report = guardSeam(TS_ROOT);
    assert.deepEqual(report.violations, []);
    // Denominator and positive control: the guard judged exactly the .ts files on disk (review
    // S-seam-2), and the compiler resolved the allowed imports of token-issue.ts and test-hooks-v2.ts.
    const disk = tsOnDisk(TS_ROOT);
    assert.ok(disk.length > 40, `the file system listed only ${disk.length} files`);
    assert.deepEqual([...report.files].sort(), disk);
    assert.deepEqual(report.allowedGuardedEdges.sort(), [
      'src/conformance/oracle/handshake-v2.ts -> src/net/reference-policy-v2.ts',
      'src/conformance/oracle/handshake-v2.ts -> src/net/test-hooks-v2.ts',
      'src/net/policy-v2.ts -> src/net/test-hooks-v2.ts',
      'src/net/reference-policy-v2.ts -> src/net/test-hooks-v2.ts',
      'src/net/reliable-v2.ts -> src/net/null-scheduler-v2.ts',
      'src/net/reliable-v2.ts -> src/net/test-hooks-v2.ts',
      'src/net/server-v2.ts -> src/net/test-hooks-v2.ts',
      'src/net/test-hooks-read-v2.ts -> src/net/test-hooks-v2.ts',
      'src/security/test-seam.ts -> src/net/null-scheduler-v2.ts',
      'src/security/test-seam.ts -> src/net/reference-policy-v2.ts',
      'src/security/test-seam.ts -> src/net/test-hooks-v2.ts',
      'src/security/test-seam.ts -> src/security/token-issue.ts',
      'src/security/token.ts -> src/security/token-issue.ts',
    ]);
    assert.deepEqual(report.allowedOutsideEdges.sort(), [
      'src/conformance/gen/categories/arena.ts -> examples/arena-lockstep.ts',
      'src/conformance/gen/categories/arena.ts -> examples/arena-replicated.ts',
      'src/conformance/gen/categories/arena.ts -> examples/tictactoe.ts',
    ]);
  });

  test('every review probe fails the guard, by import or by loader (negative controls)', () => {
    const fixture = seamFixture();
    try {
      const report = guardSeam(fixture, new Set(), TS_ROOT);
      for (const probe of [...RESOLUTION_PROBES, ...LOADER_PROBES]) {
        // The report's paths are case-folded where the file system folds case.
        const file = `src/net/zz-${probe}.ts`.toLowerCase();
        assert.ok(
          report.violations.some((v) => v.toLowerCase().startsWith(`${file}:`)),
          `${probe} passed the guard: ${report.violations.join(' | ')}`,
        );
      }
      // The copied tree itself is clean, and so is a file that only quotes every loader in a
      // comment and a string: only probes are refused.
      assert.ok(report.files.includes('src/net/zz-quoted.ts'));
      assert.deepEqual(
        report.violations.filter((v) => !v.startsWith('src/net/zz-') || v.startsWith('src/net/zz-quoted.ts')),
        [],
      );
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });

  test('a relay of the mint by an importer it allows fails the guard, and each needs its rule (review S-seam-1)', () => {
    const fixture = seamFixture('mint');
    try {
      for (const { file, text } of MINT_RELAY_PLANTS) writeFileSync(join(fixture, file), readFileSync(join(fixture, file), 'utf8') + text);
      const flagged = (report: { violations: string[] }, file: string) => report.violations.some((v) => v.startsWith(`${file}:`));
      const all = guardSeam(fixture, new Set(), TS_ROOT);
      for (const { file } of MINT_RELAY_PLANTS) assert.ok(flagged(all, file), `${file}'s relay passed the guard: ${all.violations.join(' | ')}`);
      for (const rule of ['mint-names', 'mint-calls'] as const) {
        const without = guardSeam(fixture, new Set([rule]), TS_ROOT);
        for (const plant of MINT_RELAY_PLANTS) {
          assert.equal(flagged(without, plant.file), plant.rule !== rule, `${plant.file} without ${rule}: ${without.violations.join(' | ')}`);
        }
      }
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });

  test('the production mint is a production policy with the default scheduler whatever it is given (review S-seam-1)', () => {
    const p = mintProductionPolicy({ kind: 'reference', scheduler: 'null', maxConnections: 7 });
    assert.equal(p.kind, 'production');
    assert.equal(p.scheduler, 'default');
    assert.equal(p.maxConnections, 7);
    assert.ok(isMintedPolicy(p) && Object.isFrozen(p));
  });

  test('a file under src/ the program never judges fails the guard: a .js relay, an excluded .ts (review S-seam-2)', () => {
    const fixture = seamFixture('files');
    try {
      for (const { file, probe } of FILE_PLANTS) writeFileSync(join(fixture, file), readFileSync(join(PROBES, probe)));
      const configPath = join(fixture, 'tsconfig.json');
      const config = JSON.parse(readFileSync(configPath, 'utf8')) as { exclude?: string[] };
      config.exclude = ['src/net/zz-e18-excluded.ts'];
      writeFileSync(configPath, JSON.stringify(config));
      const on = (report: { violations: string[] }, file: string) => report.violations.filter((v) => v.toLowerCase().startsWith(`${file.toLowerCase()}:`));
      const all = guardSeam(fixture, new Set(), TS_ROOT);
      assert.deepEqual(on(all, 'src/net/zz-e17-js-relay-shim.js'), ['src/net/zz-e17-js-relay-shim.js: not a .ts or .d.ts file']);
      assert.deepEqual(on(all, 'src/net/zz-e18-excluded.ts'), ['src/net/zz-e18-excluded.ts: under src/ and never judged']);
      // The importer and the .d.ts are judged, and pass: the relay is caught as a file, not as an edge.
      assert.ok(all.files.includes('src/net/zz-e17-js-relay.ts') && all.files.includes('src/net/zz-e17-js-relay-shim.d.ts'));
      // Positive control: without the rule the trio and the excluded file pass, as the review measured.
      const without = guardSeam(fixture, new Set(['files-on-disk']), TS_ROOT);
      for (const { file } of FILE_PLANTS) assert.deepEqual(on(without, file), [], file);
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });

  test('a built-in that loads modules by a run-time path is refused outside src/conformance/ only (review S-seam-3)', () => {
    const fixture = seamFixture('loaders');
    try {
      // One plant per refused specifier, under src/net, and all of them in one module under src/conformance/.
      const plants = PROCESS_LOADERS.map((spec, i) => ({ spec, file: `src/net/zz-loader-${i}.ts` }));
      for (const { spec, file } of plants) writeFileSync(join(fixture, file), `import * as m from '${spec}';\nexport const loader = m;\n`);
      const tool = 'src/conformance/zz-loaders-ok.ts';
      writeFileSync(join(fixture, tool), PROCESS_LOADERS.map((spec, i) => `import * as m${i} from '${spec}';\n`).join('') + `export const loaders = [${PROCESS_LOADERS.map((_, i) => `m${i}`).join(', ')}];\n`);
      const on = (report: { violations: string[] }, file: string) => report.violations.filter((v) => v.startsWith(`${file}:`));
      const probes = ['src/net/zz-e19-worker.ts', 'src/net/zz-e20-spawn.ts', ...plants.map((p) => p.file)];
      const all = guardSeam(fixture, new Set(), TS_ROOT);
      for (const { spec, file } of plants) assert.deepEqual(on(all, file), [`${file}: imports ${spec}, which loads modules by a run-time path`]);
      // Negative control: the conformance tools may import every one of them.
      assert.ok(all.files.includes(tool));
      assert.deepEqual(on(all, tool), []);
      // Positive control: each is refused by the loader ban and by the shipping built-ins' allowlist (review
      // GRD3-1), each alone, and passes only with both off (each resolves, through @types/node).
      for (const rule of ['process-loaders', 'src-imports'] as const) {
        const one = guardSeam(fixture, new Set([rule]), TS_ROOT);
        for (const file of probes) assert.ok(on(one, file).length > 0, `${file} without ${rule}`);
      }
      const without = guardSeam(fixture, new Set(['process-loaders', 'src-imports']), TS_ROOT);
      for (const file of probes) assert.deepEqual(on(without, file), [], file);
      for (const file of probes) assert.ok(on(all, file).length > 0, file);
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });

  test('the round-2 rules each refuse their plants, and each plant passes with its rule off (reviews G-seam-1 to G-seam-4)', () => {
    const fixture = seamFixture('round2');
    try {
      const plant = (file: string, text: string) => {
        mkdirSync(join(fixture, file, '..'), { recursive: true });
        writeFileSync(join(fixture, file), text);
      };
      // G-seam-4: an ambient module under src/ answers a specifier no file does, a bare name or a URL.
      plant('src/net/zz-g4-ambient.d.ts', "declare module 'zz-not-a-package' { export const relay: unknown; }\n");
      plant('src/net/zz-g4-ambient-user.ts', "import { relay } from 'zz-not-a-package';\nexport const r = relay;\n");
      const data = 'data:text/javascript,const{pathToFileURL}=await import("node:url");export const{referencePolicyV2}=await import(pathToFileURL(process.cwd()+"/src/net/reference-policy-v2.ts").href)';
      plant('src/net/zz-g4-url.d.ts', `declare module '${data}' { export const referencePolicyV2: () => { scheduler: string }; }\n`);
      plant('src/net/zz-g4-url-user.ts', `import { referencePolicyV2 } from '${data}';\nexport const r = referencePolicyV2;\n`);
      // G-seam-1: a relative import into a directory named node_modules outside src/.
      plant('examples/node_modules/zz-relay.js', "export { referencePolicyV2 as r } from '../../src/net/reference-policy-v2.ts';\n");
      plant('examples/node_modules/zz-relay.d.ts', 'export declare const r: unknown;\n');
      plant('src/net/zz-g1-nm.ts', "import { r } from '../../examples/node_modules/zz-relay.js';\nexport const rr = r;\n");
      // G-seam-2: the test runner loads a file by path into the shipping process.
      plant('src/net/zz-g2-testrun.ts', "import { run } from 'node:test';\nexport const go = (f: string): unknown => run({ files: [f], isolation: 'none' });\n");
      // G-seam-3: process methods that start or load code by a path, with no import; each spelling.
      const methods = {
        'src/net/zz-g3-execve.ts': 'export const go = (f: string): void => process.execve?.(process.execPath, [process.execPath, f]);\n',
        'src/net/zz-g3-binding.ts': "export const go = (): unknown => (process as unknown as { binding: (m: string) => unknown }).binding('spawn_sync');\n",
        'src/net/zz-g3-dlopen.ts': 'export const go = (f: string): void => process.dlopen({ exports: {} }, f);\n',
        'src/net/zz-g3-linked.ts': "export const go = (): unknown => (process as unknown as Record<string, (m: string) => unknown>)['_linkedBinding']!('x');\n",
        'src/net/zz-g3-import.ts': "import { dlopen } from 'node:process';\nexport const go = dlopen;\n",
        'src/net/zz-g3-destructure.ts': 'const { execve } = process;\nexport const go = execve;\n',
      };
      for (const [file, text] of Object.entries(methods)) plant(file, text);
      // The negative control: the same process methods under src/conformance/ pass.
      plant(
        'src/conformance/zz-g3-ok.ts',
        [
          "import { dlopen } from 'node:process';",
          'const { execve } = process;',
          "export const tools = [dlopen, execve, process.execve, process.dlopen, (process as unknown as Record<string, unknown>)['_linkedBinding'], (process as unknown as { binding: unknown }).binding];",
          '',
        ].join('\n'),
      );
      const on = (report: { violations: string[] }, file: string) => report.violations.filter((v) => v.toLowerCase().startsWith(`${file.toLowerCase()}:`));
      const cases: [string[], GuardRule[]][] = [
        [['src/net/zz-g4-ambient.d.ts', 'src/net/zz-g4-ambient-user.ts'], ['ambient-modules']],
        // The URL pair is refused by its specifier and by its ambient declaration: only with both off does it pass.
        [['src/net/zz-g4-url.d.ts'], ['ambient-modules']],
        [['src/net/zz-g4-url-user.ts'], ['ambient-modules', 'url-specifiers']],
        // Also outside the general import rule (review GRD-2): only with both off does it pass.
        [['src/net/zz-g1-nm.ts'], ['node-modules-path', 'src-imports']],
        [['src/net/zz-g2-testrun.ts'], ['process-loaders', 'src-imports']],
        [Object.keys(methods).filter((f) => f !== 'src/net/zz-g3-import.ts'), ['process-methods']],
        // It imports node:process, which shipping code does not (review GRD3-1).
        [['src/net/zz-g3-import.ts'], ['process-methods', 'src-imports']],
      ];
      const all = guardSeam(fixture, new Set(), TS_ROOT);
      for (const [files] of cases) for (const file of files) assert.ok(on(all, file).length > 0, `${file} passed the guard: ${all.violations.join(' | ')}`);
      assert.ok(all.files.includes('src/conformance/zz-g3-ok.ts'));
      assert.deepEqual(on(all, 'src/conformance/zz-g3-ok.ts'), [], 'the conformance tools may use the process methods');
      // Each URL rule alone still refuses the URL pair's importer.
      for (const rule of ['ambient-modules', 'url-specifiers'] as const) assert.ok(on(guardSeam(fixture, new Set([rule]), TS_ROOT), 'src/net/zz-g4-url-user.ts').length > 0, `without ${rule}`);
      for (const rule of ['node-modules-path', 'src-imports'] as const) assert.ok(on(guardSeam(fixture, new Set([rule]), TS_ROOT), 'src/net/zz-g1-nm.ts').length > 0, `without ${rule}`);
      for (const [files, rules] of cases) {
        const without = guardSeam(fixture, new Set(rules), TS_ROOT);
        for (const file of files) assert.deepEqual(on(without, file), [], `${file} without ${rules.join(', ')}`);
        // A plant two rules refuse is refused by each alone.
        if (rules.length > 1) {
          for (const rule of rules) {
            const one = guardSeam(fixture, new Set([rule]), TS_ROOT);
            for (const file of files) assert.ok(on(one, file).length > 0, `${file} without only ${rule}`);
          }
        }
      }
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });

  test('round 3: one import rule for shipping code, one name check, each plant passing with its rule off (reviews GRD-2 to GRD-5)', () => {
    const fixture = seamFixture('round3');
    // A package outside the fixture, in the node_modules/ of an ancestor of it (node_modules/.cache/node_modules):
    // under the real tree's node_modules/, so for run A an undeclared package there; for run B an ancestor's.
    const pkg = join(fixture, '..', 'node_modules', `zz-r3-${process.pid}`);
    const empty = join(fixture, '..', `zz-r3-modules-${process.pid}`);
    try {
      mkdirSync(pkg, { recursive: true });
      writeFileSync(join(pkg, 'package.json'), JSON.stringify({ name: `zz-r3-${process.pid}`, type: 'module', types: 'index.d.ts', main: 'index.js' }));
      writeFileSync(join(pkg, 'index.d.ts'), 'export declare const r: unknown;\n');
      writeFileSync(join(pkg, 'index.js'), `export { referencePolicyV2 as r } from ${JSON.stringify(join(TS_ROOT, 'src/net/reference-policy-v2.ts').split('\\').join('/'))};\n`);
      mkdirSync(join(empty, 'node_modules'), { recursive: true });
      writeFileSync(join(empty, 'package.json'), '{}');
      const plant = (file: string, text: string) => writeFileSync(join(fixture, file), text);
      // GRD-2, GRD-5: shipping code imports only built-ins, src/ and declared dependencies.
      plant('src/net/zz-r3-pkg.ts', `import { r } from 'zz-r3-${process.pid}';\nexport const rr = r;\n`);
      plant('src/net/zz-r3-tsapi.ts', "import { API } from 'typescript/unstable/sync';\nexport const go = (p: string): unknown => new API({ tsserverPath: p });\n");
      // GRD-4: the loader names as literals.
      const loaders = {
        'src/net/zz-r3-gbm.ts': "export const g = (process as unknown as Record<string, unknown>)['getBuiltinModule'];\n",
        'src/net/zz-r3-geval.ts': "export const e = (globalThis as unknown as Record<string, unknown>)['eval'];\n",
        'src/net/zz-r3-gbm-template.ts': 'export const g = (process as unknown as Record<string, unknown>)[`getBuiltinModule`];\n',
        'src/net/zz-r3-gbm-key.ts': "const { 'getBuiltinModule': g } = process as unknown as Record<string, unknown>;\nexport const gg = g;\n",
      };
      // GRD-3: the process methods by a re-export, an assignment destructure, a computed key.
      const methods = {
        'src/net/zz-r3-reexport.ts': "export { dlopen, execve } from 'node:process';\n",
        'src/net/zz-r3-assign.ts': 'let execve: unknown;\nlet d: unknown;\n({ execve } = process);\n({ dlopen: d } = process);\nexport const x = [execve, d];\n',
        'src/net/zz-r3-computed.ts': "const { ['dlopen']: d2 } = process;\nexport const x = d2;\n",
      };
      for (const [file, text] of [...Object.entries(loaders), ...Object.entries(methods)]) plant(file, text);
      const on = (report: { violations: string[] }, file: string) => report.violations.filter((v) => v.toLowerCase().startsWith(`${file.toLowerCase()}:`));
      const runA: [string[], GuardRule[]][] = [
        [['src/net/zz-r3-pkg.ts', 'src/net/zz-r3-tsapi.ts'], ['src-imports']],
        [Object.keys(loaders), ['loader-names']],
        [Object.keys(methods).filter((f) => f !== 'src/net/zz-r3-reexport.ts'), ['process-methods']],
        // It re-exports from node:process, which shipping code does not import (review GRD3-1).
        [['src/net/zz-r3-reexport.ts'], ['process-methods', 'src-imports']],
      ];
      const all = guardSeam(fixture, new Set(), TS_ROOT);
      for (const [files, rules] of runA) {
        for (const file of files) assert.ok(on(all, file).length > 0, `${file} passed the guard: ${all.violations.join(' | ')}`);
        const without = guardSeam(fixture, new Set(rules), TS_ROOT);
        for (const file of files) assert.deepEqual(on(without, file), [], `${file} without ${rules.join(', ')}`);
        if (rules.length > 1) {
          for (const rule of rules) {
            const one = guardSeam(fixture, new Set([rule]), TS_ROOT);
            for (const file of files) assert.ok(on(one, file).length > 0, `${file} without only ${rule}`);
          }
        }
      }
      // Run B: modulesRoot is an empty package root, so the package is an ancestor's node_modules, not
      // the modules root's: refused by both node_modules rules, each alone, and passed only with both off.
      const b = (o: GuardRule[]) => on(guardSeam(fixture, new Set(o), empty), 'src/net/zz-r3-pkg.ts');
      assert.ok(b([]).length > 0 && b(['src-imports']).length > 0 && b(['node-modules-path']).length > 0, 'the ancestor route');
      assert.deepEqual(b(['src-imports', 'node-modules-path']), []);
    } finally {
      rmSync(fixture, { recursive: true, force: true });
      rmSync(pkg, { recursive: true, force: true });
      rmSync(empty, { recursive: true, force: true });
      const parent = join(fixture, '..', 'node_modules');
      if (readdirSync(parent).length === 0) rmSync(parent, { recursive: true, force: true });
    }
  });

  test('round 4: the shipping built-ins are an allowlist, and the name check reads through wrappers (reviews GRD3-1, GRD3-2)', () => {
    const fixture = seamFixture('round4');
    try {
      const plant = (file: string, text: string) => writeFileSync(join(fixture, file), text);
      // GRD3-1: node:sqlite loads a native library by path; crypto.setEngine an engine library.
      plant('src/net/zz-r4-sqlite.ts', "import { DatabaseSync } from 'node:sqlite';\nexport const go = (f: string): void => new DatabaseSync(':memory:', { allowExtension: true }).loadExtension(f);\n");
      plant('src/net/zz-r4-engine.ts', "import { setEngine } from 'node:crypto';\nexport const go = (f: string): void => setEngine(f);\n");
      // GRD3-2: a literal name inside parentheses, `as`, `satisfies`, `<T>` and `!`.
      const wrapped = {
        'src/net/zz-r4-paren.ts': "export const g = (process as unknown as Record<string, unknown>)[('getBuiltinModule')];\n",
        'src/net/zz-r4-as.ts': "export const g = (process as unknown as Record<string, unknown>)['getBuiltinModule' as string];\n",
        'src/net/zz-r4-satisfies.ts': "export const e = (globalThis as unknown as Record<string, unknown>)['eval' satisfies string];\n",
        'src/net/zz-r4-assertion.ts': "export const g = (process as unknown as Record<string, unknown>)[<string>'getBuiltinModule'];\n",
        'src/net/zz-r4-nonnull.ts': "const { [('dlopen' as 'dlopen')!]: d } = process;\nexport const x = d;\n",
      };
      for (const [file, text] of Object.entries(wrapped)) plant(file, text);
      const on = (report: { violations: string[] }, file: string) => report.violations.filter((v) => v.toLowerCase().startsWith(`${file.toLowerCase()}:`));
      const cases: [string[], GuardRule[]][] = [
        [['src/net/zz-r4-sqlite.ts'], ['process-loaders', 'src-imports']],
        [['src/net/zz-r4-engine.ts'], ['process-methods']],
        [['src/net/zz-r4-paren.ts', 'src/net/zz-r4-as.ts', 'src/net/zz-r4-satisfies.ts', 'src/net/zz-r4-assertion.ts'], ['loader-names']],
        [['src/net/zz-r4-nonnull.ts'], ['process-methods']],
      ];
      const all = guardSeam(fixture, new Set(), TS_ROOT);
      for (const [files, rules] of cases) {
        for (const file of files) assert.ok(on(all, file).length > 0, `${file} passed the guard: ${all.violations.join(' | ')}`);
        const without = guardSeam(fixture, new Set(rules), TS_ROOT);
        for (const file of files) assert.deepEqual(on(without, file), [], `${file} without ${rules.join(', ')}`);
        if (rules.length > 1) {
          for (const rule of rules) {
            const one = guardSeam(fixture, new Set([rule]), TS_ROOT);
            for (const file of files) assert.ok(on(one, file).length > 0, `${file} without only ${rule}`);
          }
        }
      }
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });
});
