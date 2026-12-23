// The v2 mutant sweep's test reporter (tools/ci/v2-mutants.ts): one line per failing test, so the
// sweep can name what killed a mutant, and recheck a failure that may be a flake, by its file.
//
// A file that dies outside a test (its import throws, it exits) is reported by Node as a failing test
// named after the file, so it is named here too. Passing tests print nothing.
//
// Line format: FAIL_LINE, then `{"file":<absolute path or null>,"test":<name>,"leaf":<bool>}`.
// `leaf` is false for a suite or a test that failed only because a subtest did.
// tools/ci/v2-mutants-recheck.ts reads the lines back.
import { FAIL_LINE } from './v2-mutants-recheck.ts';

interface FailEvent {
  type: string;
  data: { file?: string; name?: string; details?: { error?: { failureType?: string } } };
}

export default async function* reporter(source: AsyncIterable<FailEvent>): AsyncGenerator<string> {
  for await (const event of source) {
    if (event.type !== 'test:fail') continue;
    const { file, name, details } = event.data;
    yield `${FAIL_LINE}${JSON.stringify({ file: file ?? null, test: name ?? '', leaf: details?.error?.failureType !== 'subtestsFailed' })}\n`;
  }
}
