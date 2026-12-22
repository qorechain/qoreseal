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

use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

pub(crate) const WEAK_KEY_STRUCTURE_TEXT: &str =
    "the key's public vector is not the shape an honest key generation produces";

/// The message the key structure probe signs (pure ML-DSA, empty context).
pub(crate) const KEY_STRUCTURE_PROBE_MESSAGE: &[u8] = b"qorechain pqc key structure probe v2";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyAlgorithm {
    MlDsa87,
    #[cfg_attr(not(test), allow(dead_code))]
    MlDsa65,
    MlKem1024,
}

const MIN_COEFFS: usize = 64;
const N: usize = 256;
const Q: u32 = 3329;
const RHO: usize = 32;
const T1_POLY_BYTES: usize = 320;
const THAT_POLY_BYTES: usize = 384;
const MLDSA87_SIZE: usize = RHO + 8 * T1_POLY_BYTES;
const MLDSA65_SIZE: usize = RHO + 6 * T1_POLY_BYTES;
const MLKEM_POLYS: usize = 4;
const MLKEM_SIZE: usize = MLKEM_POLYS * THAT_POLY_BYTES + 32;

/// Whether `public_key` fails the version 2 rule. A key of another size
/// returns false: it is refused elsewhere.
pub(crate) fn has_weak_key_structure(algorithm: KeyAlgorithm, public_key: &[u8]) -> bool {
    if has_weak_key_structure_v1(algorithm, public_key) {
        return true;
    }
    match (algorithm, public_key.len()) {
        (KeyAlgorithm::MlDsa87, MLDSA87_SIZE) => {
            weak_t1(&public_key[RHO..], 8, in_band)
                || structure_probe_verifies_ml_dsa_87(public_key)
        }
        (KeyAlgorithm::MlDsa65, MLDSA65_SIZE) => weak_t1(&public_key[RHO..], 6, in_band),
        (KeyAlgorithm::MlKem1024, MLKEM_SIZE) => weak_small_t(public_key),
        _ => false,
    }
}

/// The version 1 rule.
pub(crate) fn has_weak_key_structure_v1(algorithm: KeyAlgorithm, public_key: &[u8]) -> bool {
    match (algorithm, public_key.len()) {
        (KeyAlgorithm::MlDsa87, MLDSA87_SIZE) => weak_t1(&public_key[RHO..], 8, in_middle),
        (KeyAlgorithm::MlDsa65, MLDSA65_SIZE) => weak_t1(&public_key[RHO..], 6, in_middle),
        (KeyAlgorithm::MlKem1024, MLKEM_SIZE) => (0..MLKEM_POLYS).any(|p| {
            let f = unpack_t_hat(&public_key[p * THAT_POLY_BYTES..(p + 1) * THAT_POLY_BYTES]);
            f.iter().filter(|&&c| (208..=3120).contains(&c)).count() < MIN_COEFFS
        }),
        _ => false,
    }
}

fn in_middle(v: u16) -> bool {
    (64..=959).contains(&v)
}

fn in_band(v: u16) -> bool {
    (64..=447).contains(&v) || (576..=959).contains(&v)
}

/// Some polynomial of t1 (FIPS 204 SimpleBitPack, 10 bits, 4 per 5 bytes)
/// has fewer than 64 coefficients inside.
fn weak_t1(t1: &[u8], k: usize, inside: fn(u16) -> bool) -> bool {
    (0..k).any(|p| {
        let b = &t1[p * T1_POLY_BYTES..(p + 1) * T1_POLY_BYTES];
        let mut n = 0;
        for g in b.as_chunks::<5>().0 {
            let (b0, b1, b2, b3, b4) = (
                u16::from(g[0]),
                u16::from(g[1]),
                u16::from(g[2]),
                u16::from(g[3]),
                u16::from(g[4]),
            );
            for c in [
                b0 | ((b1 & 0x03) << 8),
                (b1 >> 2) | ((b2 & 0x0f) << 6),
                (b2 >> 4) | ((b3 & 0x3f) << 4),
                (b3 >> 6) | (b4 << 2),
            ] {
                if inside(c) {
                    n += 1;
                }
            }
        }
        n < MIN_COEFFS
    })
}

/// One 384-byte polynomial (FIPS 203 ByteEncode12).
fn unpack_t_hat(b: &[u8]) -> [u32; N] {
    let mut f = [0u32; N];
    for (j, g) in b.as_chunks::<3>().0.iter().enumerate() {
        f[2 * j] = u32::from(g[0]) | (u32::from(g[1] & 0x0f) << 8);
        f[2 * j + 1] = u32::from(g[1] >> 4) | (u32::from(g[2]) << 4);
    }
    f
}

/// ZETAS[i] = 17^BitRev7(i) mod q (FIPS 203, Appendix A).
fn zetas() -> [u32; 128] {
    let mut z = [0u32; 128];
    for (i, zi) in z.iter_mut().enumerate() {
        let r = (i as u8).reverse_bits() >> 1;
        let mut v = 1u32;
        for _ in 0..r {
            v = v * 17 % Q;
        }
        *zi = v;
    }
    z
}

/// FIPS 203 Algorithm 10 (NTT^-1), ending with the factor 128^-1 = 3303.
fn inv_ntt(f: &mut [u32; N]) {
    let z = zetas();
    let mut i = 127;
    let mut len = 2;
    while len <= 128 {
        let mut start = 0;
        while start < N {
            let zeta = z[i];
            i -= 1;
            for j in start..start + len {
                let t = f[j];
                f[j] = (t + f[j + len]) % Q;
                f[j + len] = zeta * ((f[j + len] + Q - t) % Q) % Q;
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for c in f.iter_mut() {
        *c = *c * 3303 % Q;
    }
}

/// Some polynomial of t = NTT^-1(t_hat) has fewer than 64 coefficients with
/// |centred value| > 208.
fn weak_small_t(public_key: &[u8]) -> bool {
    (0..MLKEM_POLYS).any(|p| {
        let mut f = unpack_t_hat(&public_key[p * THAT_POLY_BYTES..(p + 1) * THAT_POLY_BYTES]);
        for c in f.iter_mut() {
            *c %= Q;
        }
        inv_ntt(&mut f);
        let n = f
            .iter()
            .filter(|&&v| {
                let c = if v > Q / 2 {
                    i64::from(v) - i64::from(Q)
                } else {
                    i64::from(v)
                };
                c.abs() > 208
            })
            .count();
        n < MIN_COEFFS
    })
}

fn shake(n: usize, parts: &[&[u8]]) -> Vec<u8> {
    let mut h = Shake256::default();
    for p in parts {
        h.update(p);
    }
    let mut out = vec![0u8; n];
    h.finalize_xof().read(&mut out);
    out
}

/// The key structure probe signature for `public_key` and `msg`:
/// c~ = SHAKE256(mu || 1024 zero bytes, 64), z = 0, h = 0 (4627 bytes).
pub(crate) fn structure_probe_signature_ml_dsa_87(public_key: &[u8], msg: &[u8]) -> Vec<u8> {
    let tr = shake(64, &[public_key]);
    let mu = shake(64, &[&tr, &[0, 0], msg]);
    let c_tilde = shake(64, &[&mu, &[0u8; 8 * 128]]);
    let mut sig = vec![0u8; 64 + 7 * 640 + 83];
    sig[..64].copy_from_slice(&c_tilde);
    for g in sig[64..64 + 7 * 640].as_chunks_mut::<5>().0 {
        g[2] = 0x08;
        g[4] = 0x80;
    }
    sig
}

/// Whether the key structure probe verifies against `public_key` for the
/// probe message.
pub(crate) fn structure_probe_verifies_ml_dsa_87(public_key: &[u8]) -> bool {
    // The FIPS 204 verifier itself, not ml_dsa_87::verify, which refuses
    // degenerate keys before verifying and would hide the probe's result.
    use fips204::traits::{SerDes, Verifier};
    let Ok(pk) = <[u8; MLDSA87_SIZE]>::try_from(public_key) else {
        return false;
    };
    let Ok(sig) = <[u8; 4627]>::try_from(
        structure_probe_signature_ml_dsa_87(public_key, KEY_STRUCTURE_PROBE_MESSAGE).as_slice(),
    ) else {
        return false;
    };
    match fips204::ml_dsa_87::PublicKey::try_from_bytes(pk) {
        Ok(k) => k.verify(KEY_STRUCTURE_PROBE_MESSAGE, &sig, &[]),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use sha2::{Digest, Sha256};

    #[test]
    fn shared_vectors() {
        // The vectors live at the repository root, outside the crate.
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vectors/key-structure-v2.json"
        );
        let f: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(
            f["probeMessage"].as_str().unwrap().as_bytes(),
            KEY_STRUCTURE_PROBE_MESSAGE
        );
        let vs = f["vectors"].as_array().unwrap();
        assert!(!vs.is_empty());
        for v in vs {
            let name = v["Name"].as_str().unwrap();
            let pk = hex::decode(v["PublicKey"].as_str().unwrap()).unwrap();
            let alg = match v["Algorithm"].as_str().unwrap() {
                "ML-DSA-87" => KeyAlgorithm::MlDsa87,
                "ML-DSA-65" => KeyAlgorithm::MlDsa65,
                "ML-KEM-1024" => KeyAlgorithm::MlKem1024,
                other => panic!("{name}: algorithm {other}"),
            };
            assert_eq!(
                has_weak_key_structure_v1(alg, &pk),
                v["WeakV1"].as_bool().unwrap(),
                "{name}: version 1"
            );
            assert_eq!(
                has_weak_key_structure(alg, &pk),
                v["WeakV2"].as_bool().unwrap(),
                "{name}"
            );
            if alg == KeyAlgorithm::MlDsa87 {
                let sig = structure_probe_signature_ml_dsa_87(&pk, KEY_STRUCTURE_PROBE_MESSAGE);
                assert_eq!(sig.len(), 4627);
                assert_eq!(
                    hex::encode(Sha256::digest(&sig)),
                    v["ProbeSignatureSha256"].as_str().unwrap(),
                    "{name}: probe sha256"
                );
                assert_eq!(
                    structure_probe_verifies_ml_dsa_87(&pk),
                    v["ProbeVerifies"].as_bool().unwrap(),
                    "{name}: probe verifies"
                );
            }
        }
    }
}
