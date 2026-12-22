// SPDX-License-Identifier: Apache-2.0
//
// Key structure rule, version 2: the rule the chain applies to the keys it
// registers, so a key it refuses is refused here before it is used.
//
// Version 1: every polynomial of the public vector has at least 64 of its 256
// coefficients in the middle of the range: ML-DSA t1 (10-bit coefficients) in
// [64, 959], ML-KEM t_hat (mod 3329) in [208, 3120].
//
// Version 2 adds, for every polynomial:
//   - ML-DSA-87 and ML-DSA-65: at least 64 t1 coefficients in [64, 447] or
//     [576, 959];
//   - ML-DSA-87: the key structure probe (c~ = H(mu || w1Encode(0)), z = 0,
//     h = 0 over the probe message) does not verify;
//   - ML-KEM-1024: t = NTT^-1(t_hat) (FIPS 203 Algorithm 10) has at least 64
//     coefficients whose centred value (in (-q/2, q/2]) exceeds 208 in
//     absolute value.
//
// An honest key generation fails any of these with probability below 1e-62.

import { shake256 } from "@noble/hashes/sha3.js";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

export const WEAK_KEY_STRUCTURE_TEXT = "the key's public vector is not the shape an honest key generation produces";

/** The message the key structure probe signs (pure ML-DSA, empty context). */
export const KEY_STRUCTURE_PROBE_MESSAGE = new TextEncoder().encode("qorechain pqc key structure probe v2");

export type KeyStructureAlgorithm = "ML-DSA-87" | "ML-DSA-65" | "ML-KEM-1024";

const MIN_COEFFS = 64;
const N = 256;
const Q = 3329;
const RHO = 32;
const T1_POLY_BYTES = 320;
const THAT_POLY_BYTES = 384;
const MLDSA87_SIZE = RHO + 8 * T1_POLY_BYTES;
const MLDSA65_SIZE = RHO + 6 * T1_POLY_BYTES;
const MLKEM_POLYS = 4;
const MLKEM_SIZE = MLKEM_POLYS * THAT_POLY_BYTES + 32;

/**
 * Whether `pub`, a public key of `algorithm`, fails the version 2 rule. A key
 * of another size returns false: it is refused elsewhere.
 */
export function hasWeakKeyStructure(algorithm: KeyStructureAlgorithm, pub: Uint8Array): boolean {
  if (hasWeakKeyStructureV1(algorithm, pub)) return true;
  if (algorithm === "ML-DSA-87" && pub.length === MLDSA87_SIZE) {
    return weakT1(pub.subarray(RHO), 8, inBand) || structureProbeVerifiesMlDsa87(pub);
  }
  if (algorithm === "ML-DSA-65" && pub.length === MLDSA65_SIZE) return weakT1(pub.subarray(RHO), 6, inBand);
  if (algorithm === "ML-KEM-1024" && pub.length === MLKEM_SIZE) return weakSmallT(pub);
  return false;
}

/** The version 1 rule. */
export function hasWeakKeyStructureV1(algorithm: KeyStructureAlgorithm, pub: Uint8Array): boolean {
  if (algorithm === "ML-DSA-87" && pub.length === MLDSA87_SIZE) return weakT1(pub.subarray(RHO), 8, inMiddle);
  if (algorithm === "ML-DSA-65" && pub.length === MLDSA65_SIZE) return weakT1(pub.subarray(RHO), 6, inMiddle);
  if (algorithm === "ML-KEM-1024" && pub.length === MLKEM_SIZE) {
    for (let p = 0; p < MLKEM_POLYS; p++) {
      const f = unpackTHat(pub, p * THAT_POLY_BYTES);
      let n = 0;
      for (const c of f) if (c >= 208 && c <= 3120) n++;
      if (n < MIN_COEFFS) return true;
    }
  }
  return false;
}

const inMiddle = (v: number): boolean => v >= 64 && v <= 959;
const inBand = (v: number): boolean => (v >= 64 && v <= 447) || (v >= 576 && v <= 959);

/** Some polynomial of t1 (FIPS 204 SimpleBitPack, 10 bits, 4 per 5 bytes) has fewer than 64 coefficients in. */
function weakT1(t1: Uint8Array, k: number, inside: (v: number) => boolean): boolean {
  for (let p = 0; p < k; p++) {
    const o = p * T1_POLY_BYTES;
    let n = 0;
    for (let i = o; i < o + T1_POLY_BYTES; i += 5) {
      const b0 = t1[i] ?? 0;
      const b1 = t1[i + 1] ?? 0;
      const b2 = t1[i + 2] ?? 0;
      const b3 = t1[i + 3] ?? 0;
      const b4 = t1[i + 4] ?? 0;
      const cs = [b0 | ((b1 & 0x03) << 8), (b1 >> 2) | ((b2 & 0x0f) << 6), (b2 >> 4) | ((b3 & 0x3f) << 4), (b3 >> 6) | (b4 << 2)];
      for (const c of cs) if (inside(c)) n++;
    }
    if (n < MIN_COEFFS) return true;
  }
  return false;
}

/** One 384-byte polynomial (FIPS 203 ByteEncode12) starting at `o`. */
function unpackTHat(b: Uint8Array, o: number): number[] {
  const f = new Array<number>(N);
  for (let i = 0, j = 0; i < THAT_POLY_BYTES; i += 3, j += 2) {
    const b0 = b[o + i] ?? 0;
    const b1 = b[o + i + 1] ?? 0;
    const b2 = b[o + i + 2] ?? 0;
    f[j] = b0 | ((b1 & 0x0f) << 8);
    f[j + 1] = (b1 >> 4) | (b2 << 4);
  }
  return f;
}

/** ZETAS[i] = 17^BitRev7(i) mod q (FIPS 203, Appendix A). */
const ZETAS: number[] = (() => {
  const z: number[] = [];
  for (let i = 0; i < 128; i++) {
    let r = 0;
    for (let b = 0; b < 7; b++) if (i & (1 << b)) r |= 1 << (6 - b);
    let v = 1;
    for (let e = 0; e < r; e++) v = (v * 17) % Q;
    z.push(v);
  }
  return z;
})();

/** FIPS 203 Algorithm 10 (NTT^-1), ending with the factor 128^-1 = 3303. */
function invNtt(f: number[]): void {
  let i = 127;
  for (let len = 2; len <= 128; len <<= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const zeta = ZETAS[i--] ?? 0;
      for (let j = start; j < start + len; j++) {
        const t = f[j] ?? 0;
        const u = f[j + len] ?? 0;
        f[j] = (t + u) % Q;
        f[j + len] = (zeta * ((u + Q - t) % Q)) % Q;
      }
    }
  }
  for (let j = 0; j < N; j++) f[j] = ((f[j] ?? 0) * 3303) % Q;
}

/** Some polynomial of t = NTT^-1(t_hat) has fewer than 64 coefficients with |centred value| > 208. */
function weakSmallT(pub: Uint8Array): boolean {
  for (let p = 0; p < MLKEM_POLYS; p++) {
    const f = unpackTHat(pub, p * THAT_POLY_BYTES).map((c) => c % Q);
    invNtt(f);
    let n = 0;
    for (const v of f) {
      const c = v > Q / 2 ? v - Q : v;
      if (c > 208 || c < -208) n++;
    }
    if (n < MIN_COEFFS) return true;
  }
  return false;
}

function shake(n: number, ...parts: Uint8Array[]): Uint8Array {
  const h = shake256.create({ dkLen: n });
  for (const p of parts) h.update(p);
  return h.digest();
}

/**
 * The key structure probe signature for `pub` and `msg`:
 * c~ = SHAKE256(mu || 1024 zero bytes, 64), z = 0, h = 0 (4627 bytes).
 */
export function structureProbeSignatureMlDsa87(pub: Uint8Array, msg: Uint8Array): Uint8Array {
  const tr = shake(64, pub);
  const mu = shake(64, tr, new Uint8Array([0, 0]), msg);
  const cTilde = shake(64, mu, new Uint8Array(8 * 128));
  const sig = new Uint8Array(64 + 7 * 640 + 83);
  sig.set(cTilde, 0);
  for (let i = 64; i < 64 + 7 * 640; i += 5) {
    sig[i + 2] = 0x08;
    sig[i + 4] = 0x80;
  }
  return sig;
}

/** Whether the key structure probe verifies against `pub` for the probe message. */
export function structureProbeVerifiesMlDsa87(pub: Uint8Array): boolean {
  if (pub.length !== MLDSA87_SIZE) return false;
  try {
    return ml_dsa87.verify(structureProbeSignatureMlDsa87(pub, KEY_STRUCTURE_PROBE_MESSAGE), KEY_STRUCTURE_PROBE_MESSAGE, pub);
  } catch {
    return false;
  }
}
