/**
 * FNV-1a 32-bit. Used for desync checksums over serialized simulation state: fast,
 * trivially portable, and a 1-in-2^32 miss per comparison is acceptable because checks
 * repeat every hash interval. Not a security primitive (see src/security for those).
 */
export function fnv1a32(data: Uint8Array, seed = 0x811c9dc5): number {
  let h = seed >>> 0;
  for (let i = 0; i < data.length; i++) {
    h ^= data[i]!;
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}
