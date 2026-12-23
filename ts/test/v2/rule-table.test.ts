import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { test } from 'node:test';

/**
 * docs/review/m2-wp12-exit8.md's rule-to-test table stays true (W12-V13): every H.n and P.n heading
 * of PROTOCOL.md's v2 part and every erratum V1–V9 has a row by id, and every citation is exactly a
 * `test('…` title in the file it names. A substring would let `"e"` pass as a citation.
 */

const here = new URL('.', import.meta.url);
const table = readFileSync(new URL('../../../docs/review/m2-wp12-exit8.md', here), 'utf8');
const protocol = readFileSync(new URL('../../../docs/PROTOCOL.md', here), 'utf8');

/**
 * The `test(` calls in a source, read as code: a comment or a string that quotes one is not a call
 * (W12-R2-13). A title is as written, with `\'` read as `'`. `skipped`: a `.skip` or `.todo` form, or
 * an options object naming `skip` or `todo`, on the test or on the file's `describe`.
 */
function testCalls(source: string): { title: string; skipped: boolean; unreadable: boolean }[] {
  const out: { title: string; skipped: boolean; unreadable: boolean }[] = [];
  let i = 0;
  const skipString = (quote: string): string => {
    let text = '';
    i++;
    while (i < source.length && source[i] !== quote) {
      if (source[i] === '\\') {
        text += source[i + 1] ?? '';
        i += 2;
      } else if (quote === '`' && source[i] === '$' && source[i + 1] === '{') {
        const start = i;
        i += 2;
        skipCode('}');
        text += source.slice(start, i + 1);
        i++;
      } else {
        text += source[i++];
      }
    }
    i++;
    return text;
  };
  /** Walks code up to the closing character at this depth, recording the calls it meets. */
  function skipCode(closing: string | null): void {
    let depth = 0;
    while (i < source.length) {
      const c = source[i]!;
      if (c === '/' && source[i + 1] === '/') {
        while (i < source.length && source[i] !== '\n') i++;
      } else if (c === '/' && source[i + 1] === '*') {
        i = source.indexOf('*/', i + 2) + 2;
      } else if (c === "'" || c === '"' || c === '`') {
        skipString(c);
      } else if (c === '{') {
        depth++;
        i++;
      } else if (c === '}') {
        if (depth === 0 && closing === '}') return;
        depth--;
        i++;
      } else {
        const call = /^(test|describe)(\.skip|\.todo|\.only)?\s*\(\s*/.exec(source.slice(i, i + 40));
        if (call !== null && !/[\w.$]/.test(source[i - 1] ?? ' ')) {
          i += call[0].length;
          const quote = source[i]!;
          if (quote !== "'" && quote !== '"' && quote !== '`') continue;
          const title = skipString(quote);
          const after = source.slice(i, i + 200);
          const rest = /^\s*,\s*\{([^{}]*)\}/.exec(after);
          // The next argument is a literal options object or the function. Anything else could hide a skip.
          const unreadable = /^\s*,\s*\{/.test(after) ? rest === null || rest[1]!.includes('...') : /^\s*,\s*(?!\(|async\b|function\b)\S/.test(after);
          const skipped = (call[2] !== undefined && call[2] !== '.only') || (rest !== null && /\b(skip|todo)\b/.test(rest[1]!));
          if (call[1] === 'test') out.push({ title, skipped, unreadable });
          else if (skipped || unreadable) out.push({ title: '\0 a skipped describe', skipped: true, unreadable });
        } else {
          i++;
        }
      }
    }
  }
  skipCode(null);
  return out;
}

/** Why a citation does not hold, or null. */
function citationProblem(file: string, title: string, source: string): string | null {
  const calls = testCalls(source);
  if (calls.some((c) => c.title === '\0 a skipped describe')) return `${file} has a skipped describe`;
  const call = calls.find((c) => c.title === title);
  if (call === undefined) return `${file} has no test titled "${title}"`;
  if (call.unreadable) return `${file}: the options of "${title}" cannot be read as a literal`;
  return call.skipped ? `${file} skips the test titled "${title}"` : null;
}

function sourceOf(file: string): string | null {
  for (const base of ['./', '../']) {
    const url = new URL(base + file, here);
    if (existsSync(url)) return readFileSync(url, 'utf8');
  }
  return null;
}

/** The v2 errata PROTOCOL.md holds, read from its section: a list here would miss the next one. */
function errataOf(spec: string): string[] {
  const start = spec.indexOf('### Errata (v2)');
  if (start < 0) return [];
  const end = spec.indexOf('\n## ', start);
  return [...spec.slice(start, end < 0 ? undefined : end).matchAll(/^\| (V\d+) \|/gm)].map((m) => m[1]!);
}

/** What is wrong with a table against a protocol text; empty when it holds. */
function problems(text: string, spec: string, source: (file: string) => string | null): string[] {
  const out: string[] = [];
  const section = text.slice(text.indexOf('## Rule to test'), text.indexOf('## Where each fix'));
  const rows = section.split('\n').filter((l) => l.startsWith('| ') && !l.startsWith('| Rule') && !l.startsWith('|---'));
  const ids = rows.map((r) => r.split('|')[1]!.trim());
  const headings = [...spec.matchAll(/^#### ([HP]\.\d+) /gm)].map((m) => m[1]!);
  if (headings.length !== 10 + 13) out.push(`${headings.length} headings, not H.1–H.10 and P.1–P.13`);
  for (const h of headings) if (!ids.some((id) => id === h || id.startsWith(`${h}-`))) out.push(`no row for ${h}`);
  const errata = errataOf(spec);
  if (errata.length === 0) out.push('no errata read from the protocol text');
  for (const v of errata) if (!ids.includes(v)) out.push(`no row for erratum ${v}`);
  for (const row of rows) {
    const cites = [...row.matchAll(/([a-z0-9-]+\.test\.ts): "([^"]+)"/g)];
    if (cites.length === 0) out.push(`a row cites nothing: ${row.slice(0, 40)}`);
    for (const [, file, title] of cites) {
      const s = source(file!);
      if (s === null) out.push(`no test file ${file}`);
      else {
        const problem = citationProblem(file!, title!, s);
        if (problem !== null) out.push(problem);
      }
    }
  }
  return out;
}

test('the table holds: every heading, every erratum, every citation exact', () => {
  assert.deepEqual(problems(table, protocol, sourceOf), []);
  const section = table.slice(table.indexOf('## Rule to test'), table.indexOf('## Where each fix'));
  const cited = [...section.matchAll(/\.test\.ts: "/g)].length;
  assert.ok(cited > 100, `${cited} citations`);
});

test('the plants: each kind of drift is reported', () => {
  const first = 'wire.test.ts: "';
  const at = table.indexOf(first);
  assert.ok(at > 0);
  const end = table.indexOf('"', at + first.length);
  const withCitation = (title: string): string => table.slice(0, at + first.length) + title + table.slice(end);
  const plant = (t: string, s = protocol): string[] => problems(t, s, sourceOf);

  assert.deepEqual(plant(withCitation('import assert')), ['wire.test.ts has no test titled "import assert"'], 'a string in the file that is no title');
  assert.deepEqual(plant(withCitation('e')), ['wire.test.ts has no test titled "e"'], 'a substring of many titles');
  assert.equal(plant(table.replace('wire.test.ts: "', 'no-such.test.ts: "')).filter((p) => p.startsWith('no test file')).length, 1);
  // V13 is M2-E37's (M2-WP21 part 2), landed by the errata patch with its row.
  assert.deepEqual(errataOf(protocol).slice(-2), ['V12', 'V13'], 'the section reads');
  assert.deepEqual(plant(table, protocol.replace('| V13 |', '| V14 | a new one |\n| V13 |')), ['no row for erratum V14'], 'an erratum with no row');
  assert.deepEqual(plant(table, protocol.replace('### Errata (v2)', '### Errata')), ['no errata read from the protocol text'], 'a section that reads nothing');
  for (const v of errataOf(protocol)) assert.deepEqual(plant(table.replace(`| ${v} |`, `| ${v}x |`)), [`no row for erratum ${v}`], `the ${v} row renamed`);
  assert.ok(plant(table, protocol.replace('#### P.10 ', '#### P.99 ')).some((p) => p.includes('no row for P.99')), 'a heading renamed');
  assert.ok(plant(table, `${protocol}\n#### P.14 New\n`).some((p) => p.includes('24 headings')), 'a twenty-fourth');
  const noRow = table.split('\n').filter((l) => !l.startsWith('| P.11 ')).join('\n');
  assert.deepEqual(plant(noRow), ['no row for P.11'], 'a row removed');
});

test('R2-13: a citation needs a real, running test call', () => {
  const holds = (source: string, title = 'a'): string | null => citationProblem('p.test.ts', title, source);
  assert.equal(holds("test('a', () => {});"), null);
  assert.equal(holds('test("a", () => {});'), null);
  assert.equal(holds('test(`a`, () => {});'), null);
  assert.equal(holds("test('a\\'b', () => {});", "a'b"), null, 'an escaped quote reads as the quote');
  assert.equal(holds('for (const x of y) test(`a ${x}`, () => {});', 'a ${x}'), null, 'a template stays as written');
  assert.equal(holds("describe('d', () => {\n  test('a', () => {});\n});"), null);
  const missing = 'p.test.ts has no test titled "a"';
  assert.equal(holds("// test('a', () => {});"), missing, 'a line comment');
  assert.equal(holds("/* test('a', () => {}); */"), missing, 'a block comment');
  assert.equal(holds("const s = \"test('a', () => {})\";"), missing, 'a string');
  assert.equal(holds("const s = `test('a', () => {})`;"), missing, 'a template');
  assert.equal(holds("mytest('a', () => {});"), missing, 'another function');
  assert.equal(holds("t.test('a', () => {});"), missing, 'another object’s method');
  const skipped = 'p.test.ts skips the test titled "a"';
  assert.equal(holds("test('a', { skip: true }, () => {});"), skipped);
  assert.equal(holds("test('a', { todo: true }, () => {});"), skipped);
  assert.equal(holds("test.skip('a', () => {});"), skipped);
  assert.equal(holds("test.todo('a');"), skipped);
  assert.equal(holds("describe('d', { skip: true }, () => {\n  test('a', () => {});\n});"), 'p.test.ts has a skipped describe');
  assert.equal(holds("describe.skip('d', () => {\n  test('a', () => {});\n});"), 'p.test.ts has a skipped describe');
  const unreadable = 'p.test.ts: the options of "a" cannot be read as a literal';
  assert.equal(holds("test('a', options, () => {});"), unreadable, 'a variable could hide a skip');
  assert.equal(holds("test('a', { ...options }, () => {});"), unreadable);
  assert.equal(holds("test('a', fn);"), unreadable, 'a named function reads the same as a variable');
  assert.equal(holds("test('a', { timeout: 5 }, () => {});"), null, 'a literal that names no skip');
  assert.equal(holds("test('a', async () => {});"), null);
  assert.equal(holds("test('a', function () {});"), null);
  assert.equal(holds("describe('d', options, () => {\n  test('a', () => {});\n});"), 'p.test.ts has a skipped describe');
  assert.equal(holds("test.only('a', () => {});"), null, 'not a skip: without --test-only it runs like any other');
});
