import { sampledDigest, sqrtNonFaults, unaryDigest, type WorkerTask } from './digest.ts';

/**
 * One fx_digest task in its own process (digest.ts): the task as JSON in argv[2]; prints
 * { ok, value } or { ok: false, message } as JSON on stdout and exits 0 or 1.
 */

// A thrown SimFault is the sqrt digest's common case: skip capturing a stack it never reads.
Error.stackTraceLimit = 0;
try {
  const task = JSON.parse(process.argv[2] ?? '') as WorkerTask;
  let value: string | number;
  if (task.kind === 'sqrt-faults') value = sqrtNonFaults(task.lo, task.hi);
  else if (task.spec.domain === 'exhaustive') value = unaryDigest(task.spec.op);
  else value = sampledDigest(task.spec.op);
  process.stdout.write(JSON.stringify({ ok: true, value }));
} catch (e) {
  process.stdout.write(JSON.stringify({ ok: false, message: e instanceof Error ? `${e.name}: ${e.message}` : String(e) }));
  process.exitCode = 1;
}
