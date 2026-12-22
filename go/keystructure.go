// SPDX-License-Identifier: Apache-2.0

package qoreseal

import (
	"crypto/sha3"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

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
//     h = 0 over keyStructureProbeMessage) does not verify;
//   - ML-KEM-1024: t = NTT^-1(t_hat) (FIPS 203 Algorithm 10) has at least 64
//     coefficients whose centred value (in (-q/2, q/2]) exceeds 208 in
//     absolute value.
//
// An honest key generation fails any of these with probability below 1e-62.

const weakKeyStructureText = "the key's public vector is not the shape an honest key generation produces"

const (
	ksMinCoeffs   = 64
	ksPolyCoeffs  = 256
	ksMlkemQ      = 3329
	ksRhoSize     = 32
	ksT1PolyBytes = ksPolyCoeffs * 10 / 8 // 320
	ksTHatBytes   = ksPolyCoeffs * 12 / 8 // 384
	ksMldsa87Size = ksRhoSize + 8*ksT1PolyBytes
	ksMldsa65Size = ksRhoSize + 6*ksT1PolyBytes
	ksMlkemPolys  = 4
	ksMlkemSize   = ksMlkemPolys*ksTHatBytes + 32
)

// keyStructureProbeMessage is the message the key structure probe signs
// (pure ML-DSA, empty context).
var keyStructureProbeMessage = []byte("qorechain pqc key structure probe v2")

// hasWeakKeyStructure reports whether pub, a public key of algorithm
// ("ML-DSA-87", "ML-DSA-65" or "ML-KEM-1024"), fails the version 2 rule. A key
// of another size or algorithm returns false: it is refused elsewhere.
func hasWeakKeyStructure(algorithm string, pub []byte) bool {
	if hasWeakKeyStructureV1(algorithm, pub) {
		return true
	}
	switch {
	case algorithm == "ML-DSA-87" && len(pub) == ksMldsa87Size:
		return weakT1Band(pub[ksRhoSize:], 8) || structureProbeVerifiesMLDSA87(pub)
	case algorithm == "ML-DSA-65" && len(pub) == ksMldsa65Size:
		return weakT1Band(pub[ksRhoSize:], 6)
	case algorithm == "ML-KEM-1024" && len(pub) == ksMlkemSize:
		return weakSmallT(pub[:ksMlkemPolys*ksTHatBytes])
	}
	return false
}

// hasWeakKeyStructureV1 is the version 1 rule.
func hasWeakKeyStructureV1(algorithm string, pub []byte) bool {
	inMiddle := func(v uint16) bool { return v >= 64 && v <= 959 }
	switch {
	case algorithm == "ML-DSA-87" && len(pub) == ksMldsa87Size:
		return weakT1(pub[ksRhoSize:], 8, inMiddle)
	case algorithm == "ML-DSA-65" && len(pub) == ksMldsa65Size:
		return weakT1(pub[ksRhoSize:], 6, inMiddle)
	case algorithm == "ML-KEM-1024" && len(pub) == ksMlkemSize:
		for p := 0; p < ksMlkemPolys; p++ {
			f := unpackTHat(pub[p*ksTHatBytes : (p+1)*ksTHatBytes])
			n := 0
			for _, v := range f {
				if v >= 208 && v <= 3120 {
					n++
				}
			}
			if n < ksMinCoeffs {
				return true
			}
		}
	}
	return false
}

func weakT1Band(t1 []byte, k int) bool {
	return weakT1(t1, k, func(v uint16) bool { return (v >= 64 && v <= 447) || (v >= 576 && v <= 959) })
}

// weakT1: some polynomial of t1 (k polynomials, FIPS 204 SimpleBitPack, 10
// bits per coefficient, 4 per 5 bytes) has fewer than 64 coefficients in.
func weakT1(t1 []byte, k int, in func(uint16) bool) bool {
	for p := 0; p < k; p++ {
		b := t1[p*ksT1PolyBytes : (p+1)*ksT1PolyBytes]
		n := 0
		for i := 0; i < ksT1PolyBytes; i += 5 {
			for _, v := range [4]uint16{
				uint16(b[i]) | uint16(b[i+1]&0x03)<<8,
				uint16(b[i+1]>>2) | uint16(b[i+2]&0x0f)<<6,
				uint16(b[i+2]>>4) | uint16(b[i+3]&0x3f)<<4,
				uint16(b[i+3]>>6) | uint16(b[i+4])<<2,
			} {
				if in(v) {
					n++
				}
			}
		}
		if n < ksMinCoeffs {
			return true
		}
	}
	return false
}

// unpackTHat decodes one 384-byte polynomial (FIPS 203 ByteEncode12).
func unpackTHat(b []byte) [ksPolyCoeffs]uint32 {
	var f [ksPolyCoeffs]uint32
	for i, j := 0, 0; i < ksTHatBytes; i, j = i+3, j+2 {
		f[j] = uint32(b[i]) | uint32(b[i+1]&0x0f)<<8
		f[j+1] = uint32(b[i+1]>>4) | uint32(b[i+2])<<4
	}
	return f
}

// mlkemZetas[i] = 17^BitRev7(i) mod q (FIPS 203, Appendix A).
var mlkemZetas = func() [128]uint32 {
	var z [128]uint32
	for i := 0; i < 128; i++ {
		r := 0
		for b := 0; b < 7; b++ {
			if i&(1<<b) != 0 {
				r |= 1 << (6 - b)
			}
		}
		v := uint32(1)
		for e := 0; e < r; e++ {
			v = v * 17 % ksMlkemQ
		}
		z[i] = v
	}
	return z
}()

// mlkemInvNTT is FIPS 203 Algorithm 10, ending with the factor 128^-1 = 3303.
func mlkemInvNTT(f *[ksPolyCoeffs]uint32) {
	i := 127
	for length := 2; length <= 128; length <<= 1 {
		for start := 0; start < ksPolyCoeffs; start += 2 * length {
			zeta := mlkemZetas[i]
			i--
			for j := start; j < start+length; j++ {
				t := f[j]
				f[j] = (t + f[j+length]) % ksMlkemQ
				f[j+length] = zeta * ((f[j+length] + ksMlkemQ - t) % ksMlkemQ) % ksMlkemQ
			}
		}
	}
	for j := range f {
		f[j] = f[j] * 3303 % ksMlkemQ
	}
}

// weakSmallT: some polynomial of t = NTT^-1(t_hat) has fewer than 64
// coefficients with |centred value| > 208.
func weakSmallT(t []byte) bool {
	for p := 0; p < ksMlkemPolys; p++ {
		f := unpackTHat(t[p*ksTHatBytes : (p+1)*ksTHatBytes])
		for j := range f {
			f[j] %= ksMlkemQ
		}
		mlkemInvNTT(&f)
		n := 0
		for _, v := range f {
			c := int32(v)
			if c > ksMlkemQ/2 {
				c -= ksMlkemQ
			}
			if c > 208 || c < -208 {
				n++
			}
		}
		if n < ksMinCoeffs {
			return true
		}
	}
	return false
}

// structureProbeSignatureMLDSA87 builds the key structure probe signature for pub
// and msg: c~ = SHAKE256(mu || 1024 zero bytes, 64), z = 0, h = 0 (4627 bytes).
func structureProbeSignatureMLDSA87(pub, msg []byte) []byte {
	tr := shake256(64, pub)
	mu := shake256(64, tr, []byte{0, 0}, msg)
	cTilde := shake256(64, mu, make([]byte, 8*128))
	sig := make([]byte, 64+7*640+83)
	copy(sig, cTilde)
	z := sig[64 : 64+7*640]
	for i := 0; i < len(z); i += 5 {
		z[i+2] = 0x08
		z[i+4] = 0x80
	}
	return sig
}

// structureProbeVerifiesMLDSA87 reports whether the key structure probe
// verifies against pub for the probe message.
func structureProbeVerifiesMLDSA87(pub []byte) bool {
	if len(pub) != mldsa87.PublicKeySize {
		return false
	}
	var pk mldsa87.PublicKey
	if pk.UnmarshalBinary(pub) != nil {
		return false
	}
	return mldsa87.Verify(&pk, keyStructureProbeMessage, nil, structureProbeSignatureMLDSA87(pub, keyStructureProbeMessage))
}

func shake256(n int, parts ...[]byte) []byte {
	h := sha3.NewSHAKE256()
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	out := make([]byte, n)
	_, _ = h.Read(out)
	return out
}
