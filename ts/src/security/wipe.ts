/**
 * Every zeroing of a secret goes through here, named by its site, so that a test can see it happen
 * on its real path (W12-V1; Rust's `Wiped` is the same idea). The observer is reached only through
 * test-seam.ts; test/v2/wipes.test.ts holds that, and asserts every site. In production it is null
 * and costs one comparison per buffer.
 *
 * What cannot be wiped from JavaScript, per site: docs/review/m2-wp12-exit8.md.
 */

export const WIPE_SITES = [
  // Server, H.6 and H.7.
  'server.initKeys',
  'server.epochKey',
  'server.tokenPlain',
  'server.kTok',
  'server.draw',
  'server.secretOnBadShare',
  'server.secret',
  'server.dh',
  'server.attemptKeys',
  'server.refuseKey',
  'server.blobPlain',
  'server.blobSecrets',
  'server.c2sKey',
  // Client, H.6 and H.7.
  'client.draw',
  'client.dh',
  'client.s2cKey',
  'client.secretsOnForged',
  'client.secretsOnMalformed',
  'client.ephemeral',
  'client.kTok',
  'client.secrets',
  'client.refuseKey',
  'client.finishEphemeral',
  'client.finishKTok',

  // A connection's keys, H.8.
  'conn.retiredSend',
  'conn.olderPrevious',
  'conn.retiredReceive',
  'conn.expiredPrevious',
  'conn.close',
  'conn.closePrevious',
  // The key schedule and the periods, H.4 and C4v2.
  'keys.digest',
  'keys.ikmPrk',
  'keys.prk0',
  'keys.pkcs8Raw',
  'keys.der',
  'keys.cookiePrev',
  'keys.blobPlain',
  'keys.blobPrev',
  'keys.blobDecodeSecrets',
  // The issuer, and the AEAD's own copy of what it opened.
  'token.issuerPlain',
  'token.issueDraw',
  'token.decodeKTok',
  'token.clientTokenKeys',
  'crypto.openBody',
] as const;

export type WipeSite = (typeof WIPE_SITES)[number];

/** Called after each buffer is zeroed; `held` says whether it held anything but zeros. */
export type WipeObserver = (site: WipeSite, buffer: Uint8Array, held: boolean) => void;

let observer: WipeObserver | null = null;

/** Zeroes each buffer: the end of a secret's use. An absent buffer is one the path never made. */
export function wipe(site: WipeSite, ...buffers: (Uint8Array | null | undefined)[]): void {
  for (const b of buffers) {
    if (b === null || b === undefined) continue;
    const held = observer !== null && b.some((v) => v !== 0);
    b.fill(0);
    observer?.(site, b, held);
  }
}

/** INTERNAL: only test-seam.ts calls this. */
export function setWipeObserver(o: WipeObserver | null): void {
  observer = o;
}
