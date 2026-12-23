import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { runCoverage } from './coverage.ts';
import { ASYNC_CATEGORIES, ASYNC_FUZZ_SEEDS_DIR, compare, compareAsyncFuzzSeeds, generate, generateAsync, generateV2, V2_CATEGORIES, VECTORS_ASYNC_DIR, VECTORS_DIR, VECTORS_V2_DIR, writeAsyncFuzzSeeds } from './generate.ts';
import { GeneratorError, OMISSIONS_SEEN, OMITTED_CASES } from './record.ts';

/**
 * The vector generator's CLI (run from ts/):
 *
 *   node src/conformance/gen/cli.ts gen [--out DIR] [--threads N] [--verify-sqrt-faults]
 *       Regenerates the vectors (default: ../vectors/v1) and manifest.json.
 *   node src/conformance/gen/cli.ts gen-async [--out DIR]
 *       Regenerates the async log's vectors (default: ../vectors/async/f1) and their manifest, and, with
 *       no --out, the async_log fuzz target's seeds (../fuzz/seeds/async_log).
 *   node src/conformance/gen/cli.ts gen-v2 [--out DIR]
 *       Regenerates wire v2's vectors (default: ../vectors/v2) and their manifest (C8v2).
 *   node src/conformance/gen/cli.ts check [--threads N]
 *       Regenerates into a temporary directory and fails on any difference from the committed
 *       vectors outside the manifest's provenance, and on a manifest digest or count that does not
 *       match the committed bytes (the drift check). Every tree, v1's, v2's and the async log's, and those seeds.
 *   node src/conformance/gen/cli.ts coverage [--omit-case NAME]...
 *       The C8 coverage bar over the generator's run; --omit-case is the negative control.
 *
 * Exit codes: 0 pass, 1 fail, 2 usage.
 */

interface Args {
  command: string;
  out?: string;
  threads?: number;
  verifySqrtFaults: boolean;
  omit: string[];
}

function parse(argv: readonly string[]): Args {
  const [command, ...rest] = argv;
  if (command === undefined) throw new GeneratorError('usage', 'a command is required: gen, check or coverage');
  const a: Args = { command, verifySqrtFaults: false, omit: [] };
  for (let i = 0; i < rest.length; i++) {
    const flag = rest[i]!;
    const value = (): string => {
      const v = rest[++i];
      if (v === undefined) throw new GeneratorError('usage', `${flag} needs a value`);
      return v;
    };
    if (flag === '--out') a.out = resolve(value());
    else if (flag === '--threads') {
      const n = Number(value());
      if (!Number.isSafeInteger(n) || n < 1) throw new GeneratorError('usage', '--threads takes a positive integer');
      a.threads = n;
    } else if (flag === '--verify-sqrt-faults') a.verifySqrtFaults = true;
    else if (flag === '--omit-case') a.omit.push(value());
    else throw new GeneratorError('usage', `unknown flag ${flag}`);
  }
  return a;
}

async function main(argv: readonly string[]): Promise<number> {
  const a = parse(argv);
  const digest = { ...(a.threads === undefined ? {} : { threads: a.threads }), verifySqrtFaults: a.verifySqrtFaults };
  switch (a.command) {
    case 'gen': {
      const out = a.out ?? VECTORS_DIR;
      if (a.omit.length > 0 && resolve(out) === resolve(VECTORS_DIR)) throw new GeneratorError('usage', '--omit-case never writes into the committed vectors; give --out');
      for (const c of a.omit) OMITTED_CASES.add(c);
      const m = await generate(out, digest);
      const unmatched = a.omit.filter((c) => !OMISSIONS_SEEN.has(c));
      if (unmatched.length > 0) throw new GeneratorError('usage', `--omit-case matched no omittable case: ${unmatched.join(', ')}`);
      const counts = Object.entries(m.categories).map(([k, e]) => `${k} ${e.count}/${e.min_count}`);
      console.log(`vectors:gen: wrote ${Object.keys(m.categories).length} categories to ${out} (${counts.join(', ')})`);
      return 0;
    }
    case 'gen-async': {
      if (a.omit.length > 0) throw new GeneratorError('usage', 'gen-async takes only --out');
      const out = a.out ?? VECTORS_ASYNC_DIR;
      const m = await generateAsync(out);
      if (a.out === undefined) writeAsyncFuzzSeeds(ASYNC_FUZZ_SEEDS_DIR);
      console.log(`vectors:gen-async: wrote ${Object.keys(m.categories).length} categories to ${out} (${Object.entries(m.categories).map(([k, e]) => `${k} ${e.count}/${e.min_count}`).join(', ')})`);
      return 0;
    }
    case 'gen-v2': {
      if (a.omit.length > 0) throw new GeneratorError('usage', 'gen-v2 takes only --out');
      const out = a.out ?? VECTORS_V2_DIR;
      const m = await generateV2(out);
      console.log(`vectors:gen-v2: wrote ${Object.keys(m.categories).length} categories to ${out} (${Object.entries(m.categories).map(([k, e]) => `${k} ${e.count}/${e.min_count}`).join(', ')})`);
      return 0;
    }
    case 'check': {
      if (a.omit.length > 0 || a.out !== undefined) throw new GeneratorError('usage', 'check takes only --threads and --verify-sqrt-faults');
      const tmp = mkdtempSync(join(tmpdir(), 'netcore-vectors-'));
      const tmpAsync = mkdtempSync(join(tmpdir(), 'netcore-vectors-async-'));
      const tmpV2 = mkdtempSync(join(tmpdir(), 'netcore-vectors-v2-'));
      try {
        await generate(tmp, digest);
        await generateAsync(tmpAsync);
        await generateV2(tmpV2);
        const problems = [...compare(tmp, VECTORS_DIR), ...compare(tmpV2, VECTORS_V2_DIR, V2_CATEGORIES), ...compare(tmpAsync, VECTORS_ASYNC_DIR, ASYNC_CATEGORIES), ...compareAsyncFuzzSeeds(ASYNC_FUZZ_SEEDS_DIR)];
        for (const p of problems) console.log(`  drift: ${p}`);
        console.log(problems.length === 0 ? 'vectors:check: OK' : `vectors:check: FAIL (${problems.length} differences)`);
        return problems.length === 0 ? 0 : 1;
      } finally {
        rmSync(tmp, { recursive: true, force: true });
        rmSync(tmpAsync, { recursive: true, force: true });
        rmSync(tmpV2, { recursive: true, force: true });
      }
    }
    case 'coverage':
      if (a.out !== undefined) throw new GeneratorError('usage', 'coverage takes only --omit-case');
      return runCoverage(a.omit, (s) => console.log(s));
    default:
      throw new GeneratorError('usage', `unknown command ${a.command}`);
  }
}

try {
  process.exitCode = await main(process.argv.slice(2));
} catch (e) {
  if (e instanceof GeneratorError) {
    console.error(`vectors: ${e.code}: ${e.message}`);
    process.exitCode = e.code === 'usage' ? 2 : 1;
  } else throw e;
}
