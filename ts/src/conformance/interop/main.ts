import { readFileSync, writeFileSync } from 'node:fs';
import { randomKey } from '../../security/crypto.ts';
import { deserializeConnectToken, issueConnectToken, serializeConnectToken } from '../../security/token.ts';
import { DEADLINE_MS, PROTOCOL_ID } from './transcript.ts';
import { isIpv4Loopback, runClient, runServer, type Outcome } from './driver.ts';

/**
 * The TS interop entry point (CONTRACTS C10). One process runs one role over real UDP on IPv4
 * loopback and writes its call log; WP11 drives it from Rust.
 *
 *   node src/conformance/interop/main.ts server --bind 127.0.0.1:<port> --key-file <path>
 *        --public-address <hex> --log <path> [--max-ttl-ms <n>] [--timeout-ms <n>]
 *   node src/conformance/interop/main.ts client --bind 127.0.0.1 --server 127.0.0.1:<port>
 *        --token-file <path> --log <path>
 *   node src/conformance/interop/main.ts issue --key-out <path> --token-out <path>
 *        --public-address <hex> --client-id <n> [--ttl-seconds <n>] [--max-ttl-ms <n>]
 *
 * Test keys travel through files and are never printed (C10): the key file holds the 32-byte token
 * key, raw; the token file holds the client token in PROTOCOL §Connect token's layout. `issue`
 * writes a fresh token key and a client token sealed under it.
 *
 * stdout carries JSON lines only: the server's `{"listening":"<address>"}` once bound, then each
 * role's `{"result":…}`, the same line its log ends with. Exit codes: 0 pass; 1 the run failed
 * (its typed code is in the result line); 2 a usage error, a file that cannot be read or does not
 * parse, or a socket that cannot bind.
 */

class UsageError extends Error {}

type Flags = Map<string, string>;

function parseFlags(args: readonly string[], allowed: readonly string[]): Flags {
  const flags: Flags = new Map();
  for (let i = 0; i < args.length; i += 2) {
    const name = args[i]!;
    const value = args[i + 1];
    if (!allowed.includes(name)) throw new UsageError(`unknown flag ${name}`);
    if (value === undefined) throw new UsageError(`${name} needs a value`);
    if (flags.has(name)) throw new UsageError(`${name} given twice`);
    flags.set(name, value);
  }
  return flags;
}

function required(f: Flags, name: string): string {
  const v = f.get(name);
  if (v === undefined) throw new UsageError(`${name} is required`);
  return v;
}

function integer(f: Flags, name: string, min: number, max: number, fallback?: number): number {
  const v = f.get(name);
  if (v === undefined) {
    if (fallback === undefined) throw new UsageError(`${name} is required`);
    return fallback;
  }
  if (!/^[0-9]{1,16}$/.test(v) || Number(v) < min || Number(v) > max) throw new UsageError(`${name} must be an integer in ${min}..=${max}`);
  return Number(v);
}

function hex(f: Flags, name: string): Uint8Array {
  const v = required(f, name);
  if (v.length === 0 || v.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(v)) throw new UsageError(`${name} must be non-empty hex`);
  return new Uint8Array(Buffer.from(v, 'hex'));
}

/** host:port, an IPv4 loopback host (C10). */
function endpoint(f: Flags, name: string): { host: string; port: number } {
  const v = required(f, name);
  const i = v.lastIndexOf(':');
  const host = v.slice(0, i);
  const port = Number(v.slice(i + 1));
  if (i <= 0 || !isIpv4Loopback(host) || !/^[0-9]{1,5}$/.test(v.slice(i + 1)) || port > 65535) throw new UsageError(`${name} must be <IPv4 loopback>:<port>, not ${v}`);
  return { host, port };
}

function readFile(path: string, what: string): Uint8Array {
  try {
    return new Uint8Array(readFileSync(path));
  } catch (e) {
    throw new UsageError(`cannot read the ${what} (${e instanceof Error && 'code' in e ? String(e.code) : 'error'})`);
  }
}

function printLine(o: object): void {
  process.stdout.write(JSON.stringify(o) + '\n');
}

function report(o: Outcome): number {
  printLine(o.result === 'pass' ? { result: 'pass', ...o.summary } : { result: 'fail', code: o.code, detail: o.detail });
  return o.result === 'pass' ? 0 : 1;
}

async function server(args: readonly string[]): Promise<number> {
  const f = parseFlags(args, ['--bind', '--key-file', '--public-address', '--log', '--max-ttl-ms', '--timeout-ms']);
  const bind = endpoint(f, '--bind');
  const tokenKey = readFile(required(f, '--key-file'), 'key file');
  if (tokenKey.length !== 32) throw new UsageError(`the key file holds ${tokenKey.length} bytes, not 32`);
  const maxTtlMs = f.has('--max-ttl-ms') ? integer(f, '--max-ttl-ms', 0, 0xffffffff) : undefined;
  return report(
    await runServer({
      host: bind.host,
      port: bind.port,
      tokenKey,
      publicAddress: hex(f, '--public-address'),
      ...(maxTtlMs === undefined ? {} : { maxTtlMs }),
      logPath: required(f, '--log'),
      // Long enough for a client that starts late and then uses its whole C10 deadline.
      timeoutMs: integer(f, '--timeout-ms', 1, 24 * 3600 * 1000, DEADLINE_MS + 60_000),
      onListening: (address) => printLine({ listening: address }),
    }),
  );
}

async function client(args: readonly string[]): Promise<number> {
  const f = parseFlags(args, ['--bind', '--server', '--token-file', '--log']);
  const host = required(f, '--bind');
  if (!isIpv4Loopback(host)) throw new UsageError('--bind must be an IPv4 loopback host');
  const serverAddress = endpoint(f, '--server');
  let token;
  try {
    token = deserializeConnectToken(readFile(required(f, '--token-file'), 'token file'), PROTOCOL_ID);
  } catch (e) {
    if (e instanceof UsageError) throw e;
    throw new UsageError('the token file is not a client token');
  }
  return report(await runClient({ host, server: `${serverAddress.host}:${serverAddress.port}`, token, logPath: required(f, '--log') }));
}

function issue(args: readonly string[]): number {
  const f = parseFlags(args, ['--key-out', '--token-out', '--public-address', '--client-id', '--ttl-seconds', '--max-ttl-ms']);
  const serverKey = randomKey();
  const token = issueConnectToken({
    protocolId: PROTOCOL_ID,
    serverKey,
    clientId: integer(f, '--client-id', 0, 0xffffffff),
    address: hex(f, '--public-address'),
    nowMs: Date.now(),
    ttlSeconds: integer(f, '--ttl-seconds', 1, 0xffffffff, 30),
    maxTtlMs: integer(f, '--max-ttl-ms', 0, 0xffffffff, 30_000),
  });
  // Owner-only files: they hold test keys.
  writeFileSync(required(f, '--key-out'), serverKey, { mode: 0o600 });
  writeFileSync(required(f, '--token-out'), serializeConnectToken(token), { mode: 0o600 });
  return 0;
}

async function main(argv: readonly string[]): Promise<number> {
  const [role, ...rest] = argv;
  if (role === 'server') return server(rest);
  if (role === 'client') return client(rest);
  if (role === 'issue') return issue(rest);
  throw new UsageError(`unknown role ${role}`);
}

/** Exits once stdout has flushed: a pipe's writes can still be queued when exit is called. */
function exitAfterFlush(code: number): void {
  process.stdout.write('', () => process.exit(code));
}

main(process.argv.slice(2)).then(exitAfterFlush, (e: unknown) => {
  process.stderr.write(`interop: ${e instanceof Error ? e.message : String(e)}\n`);
  exitAfterFlush(2);
});
