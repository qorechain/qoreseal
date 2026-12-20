// SPDX-License-Identifier: Apache-2.0

package qoreseal

import (
	"bytes"
	"strings"
	"testing"
)

// The message-object form must encode to exactly the bytes of the Any form,
// and expose what a gogoproto-based SDK (sdk.Msg) reads: the full message
// name and Marshal.
func TestKemRegistryMsgMatchesAny(t *testing.T) {
	keys := genKeys(t)
	sender := "qor19rl4cm2hmr8afy4kldpxz3fka4jguq0agt672h"

	reg, err := NewRegisterKemKeyMsg(sender, keys.MlkemPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	any := must(BuildRegisterKemKeyMessage(sender, keys.MlkemPublicKey))
	raw, err := reg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, any.Value) || reg.TypeURL() != any.TypeURL || reg.Any().TypeURL != any.TypeURL || !bytes.Equal(reg.Any().Value, any.Value) {
		t.Fatal("register: message form and Any form differ")
	}
	if reg.XXX_MessageName() != "qorechain.pqc.v1.MsgRegisterKEMKey" || "/"+reg.XXX_MessageName() != MsgRegisterKemKeyTypeURL {
		t.Fatalf("register: message name %q", reg.XXX_MessageName())
	}
	if reg.Sender != sender || reg.AlgorithmID != AlgorithmMLKEM1024 || !bytes.Equal(reg.PublicKey, keys.MlkemPublicKey) {
		t.Fatal("register: fields")
	}

	rem, err := NewRemoveKemKeyMsg(strings.ToUpper(sender))
	if err != nil {
		t.Fatal(err)
	}
	remAny := must(BuildRemoveKemKeyMessage(sender))
	raw, _ = rem.Marshal()
	if !bytes.Equal(raw, remAny.Value) || rem.TypeURL() != MsgRemoveKemKeyTypeURL || rem.Sender != sender {
		t.Fatal("remove: message form and Any form differ")
	}
	if rem.XXX_MessageName() != "qorechain.pqc.v1.MsgRemoveKEMKey" {
		t.Fatalf("remove: message name %q", rem.XXX_MessageName())
	}
	if rem.String() == "" {
		t.Fatal("String is empty")
	}
	rem.ProtoMessage()
}

func TestKemRegistryMsgChecksInput(t *testing.T) {
	if _, err := NewRegisterKemKeyMsg("nope", genKeys(t).MlkemPublicKey); err == nil {
		t.Fatal("bad sender accepted")
	}
	if _, err := NewRegisterKemKeyMsg("qor19rl4cm2hmr8afy4kldpxz3fka4jguq0agt672h", make([]byte, 10)); err == nil {
		t.Fatal("bad key accepted")
	}
	if _, err := NewRemoveKemKeyMsg("nope"); err == nil {
		t.Fatal("bad sender accepted")
	}
	m, _ := NewRemoveKemKeyMsg("qor19rl4cm2hmr8afy4kldpxz3fka4jguq0agt672h")
	m.Reset()
	if m.Sender != "" {
		t.Fatal("Reset left the sender")
	}
}
