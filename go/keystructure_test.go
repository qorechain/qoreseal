// SPDX-License-Identifier: Apache-2.0
//
// The key structure rule (version 2) against vectors/key-structure-v2.json.

package qoreseal

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type keyStructureVector struct {
	Name                 string `json:"Name"`
	Algorithm            string `json:"Algorithm"`
	PublicKey            string `json:"PublicKey"`
	WeakV1               bool   `json:"WeakV1"`
	WeakV2               bool   `json:"WeakV2"`
	ProbeVerifies        *bool  `json:"ProbeVerifies"`
	ProbeSignatureSha256 string `json:"ProbeSignatureSha256"`
}

func loadKeyStructureVectors(t *testing.T) (string, []keyStructureVector) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "vectors", "key-structure-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		ProbeMessage string               `json:"probeMessage"`
		Vectors      []keyStructureVector `json:"vectors"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) == 0 {
		t.Fatal("no key structure vectors")
	}
	return f.ProbeMessage, f.Vectors
}

func TestKeyStructureVectors(t *testing.T) {
	probe, vs := loadKeyStructureVectors(t)
	if probe != string(keyStructureProbeMessage) {
		t.Fatalf("probe message %q, want %q", keyStructureProbeMessage, probe)
	}
	for _, v := range vs {
		pub := mustHex(t, v.PublicKey)
		if got := hasWeakKeyStructureV1(v.Algorithm, pub); got != v.WeakV1 {
			t.Errorf("%s: version 1 weak = %v, want %v", v.Name, got, v.WeakV1)
		}
		if got := hasWeakKeyStructure(v.Algorithm, pub); got != v.WeakV2 {
			t.Errorf("%s: weak = %v, want %v", v.Name, got, v.WeakV2)
		}
		if v.Algorithm == "ML-DSA-87" {
			sig := structureProbeSignatureMLDSA87(pub, keyStructureProbeMessage)
			if len(sig) != 4627 {
				t.Fatalf("%s: probe signature is %d bytes", v.Name, len(sig))
			}
			h := sha256.Sum256(sig)
			if hex.EncodeToString(h[:]) != v.ProbeSignatureSha256 {
				t.Errorf("%s: probe signature sha256 differs", v.Name)
			}
			if v.ProbeVerifies == nil {
				t.Fatalf("%s: no ProbeVerifies", v.Name)
			}
			if got := structureProbeVerifiesMLDSA87(pub); got != *v.ProbeVerifies {
				t.Errorf("%s: probe verifies = %v, want %v", v.Name, got, *v.ProbeVerifies)
			}
		}
	}
}

func TestKeyStructureMlkemValidation(t *testing.T) {
	_, vs := loadKeyStructureVectors(t)
	for _, v := range vs {
		if v.Algorithm != "ML-KEM-1024" {
			continue
		}
		pub := mustHex(t, v.PublicKey)
		err := ValidateMlkemPublicKey(pub)
		_, _, encErr := MlkemEncapsulate(pub)
		if !v.WeakV2 {
			if err != nil || encErr != nil {
				t.Errorf("%s: refused: %v / %v", v.Name, err, encErr)
			}
			continue
		}
		for _, e := range []error{err, encErr} {
			var qe *Error
			if !errors.As(e, &qe) || qe.Code != CodeInvalidKey {
				t.Errorf("%s: want INVALID_KEY, got %v", v.Name, e)
			}
		}
		if err != nil && !isAllZeroBytes(pub[:1536]) && !strings.Contains(err.Error(), weakKeyStructureText) {
			t.Errorf("%s: message %q", v.Name, err)
		}
		_, sealErr := Seal(SealArgs{
			ChainID: "qorechain-diana", Purpose: "test", Plaintext: []byte("x"),
			Recipients: []SealRecipient{{MlkemPublicKey: pub}}, Mode: ModeMlkem,
		})
		var qe *Error
		if !errors.As(sealErr, &qe) || qe.Code != CodeInvalidKey {
			t.Errorf("%s: seal: want INVALID_KEY, got %v", v.Name, sealErr)
		}
	}
}

func TestKeyStructureCardPqKey(t *testing.T) {
	v := loadVectors(t)
	c := v.Card
	var card RecipientCard
	if err := json.Unmarshal(c.Card, &card); err != nil {
		t.Fatal(err)
	}
	sealKeys := must(DeriveSealKeys(c.Mnemonic, MnemonicOptions{Index: c.SealKeysIndex}))
	_, vs := loadKeyStructureVectors(t)
	for _, k := range vs {
		if k.Algorithm != "ML-DSA-87" || !k.WeakV2 {
			continue
		}
		_, err := VerifyRecipientCard(VerifyRecipientCardArgs{
			Card: card, ChainID: v.ChainID, Address: c.Address, PqPublicKey: mustHex(t, k.PublicKey), MlkemPublicKey: sealKeys.MlkemPublicKey,
		})
		var qe *Error
		if !errors.As(err, &qe) || qe.Code != CodeCardInvalid || !strings.Contains(qe.Message, weakKeyStructureText) {
			t.Errorf("%s: want CARD_INVALID with the key structure message, got %v", k.Name, err)
		}
	}
}

func isAllZeroBytes(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}
