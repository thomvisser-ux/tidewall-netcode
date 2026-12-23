import { NetClientV2 } from '../../src/net/client-v2.ts';
import { SimNetwork } from '../../src/net/simulated.ts';
import { HS_UDP, TEST_PROTOCOL_ID_V2, encodeAddrSet, encodeChallengeHead, encodeRefuseHead } from '../../src/net/wire-v2.ts';
import { TOKEN_SEALED } from '../../src/net/wire-v2.ts';
import { nonceFromCounter, seal } from '../../src/security/crypto.ts';
import { deriveAttemptSecrets, deriveRefuseKey, packetKey, transcriptHash, x25519Public } from '../../src/security/keys-v2.ts';
import type { ClientTokenV2 } from '../../src/security/token-v2.ts';
import { CountingEntropy, SERVER, SERVER_ADDR } from './rig.ts';

/** A client mid-request; the test plays the server, with the keys (client.test.ts, wipes.test.ts). */

export const kTok = new Uint8Array(32).fill(0x42);
const profileAddr = encodeAddrSet(SERVER_ADDR);

export function fixture(suite: 1 | 2 = 2, over: { handshakeTimeoutMs?: number } = {}) {
  const net = new SimNetwork(1);
  const sent: Uint8Array[] = [];
  const socket = net.createSocket('10.0.0.2:4000');
  socket.send = (_to, d): void => void sent.push(d);
  const token: ClientTokenV2 = { protocolId: TEST_PROTOCOL_ID_V2, expiresAt: 2000, entries: [{ addrSet: SERVER_ADDR, suite, keyId: 1, nonce: new Uint8Array(12), sealedToken: new Uint8Array(TOKEN_SEALED), kTok: kTok.slice() }] };
  const c = new NetClientV2({ socket, token, serverAddress: SERVER, now: () => net.now, protocolEntropy: new CountingEntropy(), maxServerToClient: 1 << 16, flushIntervalMs: 5, ...over });
  c.connect(0);
  c.update(0);
  const request = sent[0]!;
  const clientRandom = request.slice(25, 57);
  const clientShare = request.slice(57, 89);
  const serverRandom = new Uint8Array(32).fill(0x33);
  const serverSecret = new Uint8Array(32).fill(0x34);
  const serverShare = suite === 1 ? x25519Public(serverSecret) : new Uint8Array(32);
  const challenge = (o: { plaintext?: Uint8Array; size?: number; share?: Uint8Array; random?: Uint8Array; cookieTag?: number; cookie?: Uint8Array; forge?: boolean; req?: Uint8Array } = {}): Uint8Array => {
    const share = o.share ?? serverShare;
    const dh = new Uint8Array(32);
    if (suite === 1) throw new Error('fixture: suite 1 Challenges go through the real server');
    const secrets = deriveAttemptSecrets({ kTok, dh, clientRandom, serverRandom, protocolId: TEST_PROTOCOL_ID_V2, profile: 0, addrSet: profileAddr, th: transcriptHash(o.req ?? request), clientShare, serverShare: share });
    const head = encodeChallengeHead({ protocolId: TEST_PROTOCOL_ID_V2, cid: new Uint8Array(8).fill(1), clientRandom: o.random ?? clientRandom, cookieTag: o.cookieTag ?? 0, cookie: o.cookie ?? new Uint8Array(16), serverRandom, serverShare: share, blob: new Uint8Array(20).fill(2) });
    const size = o.size ?? HS_UDP;
    const plaintext = o.plaintext ?? new Uint8Array(size - head.length - 16);
    const sealed = seal(o.forge === true ? new Uint8Array(32) : packetKey(secrets.s2c), nonceFromCounter(0), head, plaintext);
    return new Uint8Array([...head, ...sealed]);
  };
  const refuse = (plain: Uint8Array, o: { forge?: boolean; random?: Uint8Array; cookieTag?: number; cookie?: Uint8Array; req?: Uint8Array } = {}): Uint8Array => {
    const key = deriveRefuseKey({ kTok, clientRandom, serverRandom, protocolId: TEST_PROTOCOL_ID_V2, profile: 0, addrSet: profileAddr, th: transcriptHash(o.req ?? request) });
    const head = encodeRefuseHead({ protocolId: TEST_PROTOCOL_ID_V2, clientRandom: o.random ?? clientRandom, cookieTag: o.cookieTag ?? 0, cookie: o.cookie ?? new Uint8Array(16), serverRandom });
    return new Uint8Array([...head, ...seal(o.forge === true ? new Uint8Array(32) : key, nonceFromCounter(0), head, plain)]);
  };
  return { net, c, sent, challenge, refuse, clientRandom, request };
}
