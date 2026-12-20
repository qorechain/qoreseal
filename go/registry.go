// SPDX-License-Identifier: Apache-2.0

package qoreseal

import (
	"fmt"
	"strings"

	qoresign "github.com/qorechain/qoresign/go"
)

// Type URLs of the chain's KEM key registry messages (qorechain.pqc.v1).
const (
	MsgRegisterKemKeyTypeURL = "/qorechain.pqc.v1.MsgRegisterKEMKey"
	MsgRemoveKemKeyTypeURL   = "/qorechain.pqc.v1.MsgRemoveKEMKey"
)

func kemSender(address string) (string, error) {
	a, err := qoresign.ParseAddress(address)
	if err != nil {
		return "", errorf(CodeInvalidArgument, "invalid account address %q", address)
	}
	return a.Bech32, nil
}

// BuildRegisterKemKeyMessage builds MsgRegisterKEMKey { sender, algorithm_id: 2, public_key }.
// Sign the transaction that carries it hybrid (qoresign.SignHybrid). Registering again replaces the key.
func BuildRegisterKemKeyMessage(sender string, mlkemPublicKey []byte) (qoresign.Any, error) {
	if err := ValidateMlkemPublicKey(mlkemPublicKey); err != nil {
		return qoresign.Any{}, err
	}
	s, err := kemSender(sender)
	if err != nil {
		return qoresign.Any{}, err
	}
	value := qoresign.Concat(
		qoresign.StringField(1, s),
		qoresign.VarintField(2, AlgorithmMLKEM1024),
		qoresign.LenField(3, mlkemPublicKey),
	)
	return qoresign.Any{TypeURL: MsgRegisterKemKeyTypeURL, Value: value}, nil
}

// BuildRemoveKemKeyMessage builds MsgRemoveKEMKey { sender }.
func BuildRemoveKemKeyMessage(sender string) (qoresign.Any, error) {
	s, err := kemSender(sender)
	if err != nil {
		return qoresign.Any{}, err
	}
	return qoresign.Any{TypeURL: MsgRemoveKemKeyTypeURL, Value: qoresign.StringField(1, s)}, nil
}

// KemRegistryMsg is a KEM registry message as a message value rather than an
// encoded Any. It has the methods a gogoproto-based SDK reads from a message
// (Reset, String, ProtoMessage, Marshal and XXX_MessageName), so it can be
// passed as an sdk.Msg, for example to the QoreChain Go SDK's
// tx.BuildHybridMessages, which encodes it to the same bytes as
// BuildRegisterKemKeyMessage / BuildRemoveKemKeyMessage. Any returns the
// encoded form for qoresign.SignHybrid.
type KemRegistryMsg struct {
	typeURL string
	// Sender is the account, in its bech32 form.
	Sender string
	// AlgorithmID is 2 (ML-KEM-1024) for a registration, 0 for a removal.
	AlgorithmID uint32
	// PublicKey is the ML-KEM-1024 public key of a registration; empty for a removal.
	PublicKey []byte
}

// NewRegisterKemKeyMsg is BuildRegisterKemKeyMessage as a message value.
func NewRegisterKemKeyMsg(sender string, mlkemPublicKey []byte) (*KemRegistryMsg, error) {
	if err := ValidateMlkemPublicKey(mlkemPublicKey); err != nil {
		return nil, err
	}
	s, err := kemSender(sender)
	if err != nil {
		return nil, err
	}
	return &KemRegistryMsg{
		typeURL:     MsgRegisterKemKeyTypeURL,
		Sender:      s,
		AlgorithmID: AlgorithmMLKEM1024,
		PublicKey:   append([]byte(nil), mlkemPublicKey...),
	}, nil
}

// NewRemoveKemKeyMsg is BuildRemoveKemKeyMessage as a message value.
func NewRemoveKemKeyMsg(sender string) (*KemRegistryMsg, error) {
	s, err := kemSender(sender)
	if err != nil {
		return nil, err
	}
	return &KemRegistryMsg{typeURL: MsgRemoveKemKeyTypeURL, Sender: s}, nil
}

// TypeURL is the message's type URL.
func (m *KemRegistryMsg) TypeURL() string { return m.typeURL }

// XXX_MessageName is the full protobuf name (the type URL without its "/").
func (m *KemRegistryMsg) XXX_MessageName() string { return strings.TrimPrefix(m.typeURL, "/") }

// Reset clears the message fields (the message kind is kept).
func (m *KemRegistryMsg) Reset() { *m = KemRegistryMsg{typeURL: m.typeURL} }

// String describes the message.
func (m *KemRegistryMsg) String() string {
	if m.typeURL == MsgRegisterKemKeyTypeURL {
		return fmt.Sprintf("%s{sender:%q algorithm_id:%d public_key:%d bytes}", m.XXX_MessageName(), m.Sender, m.AlgorithmID, len(m.PublicKey))
	}
	return fmt.Sprintf("%s{sender:%q}", m.XXX_MessageName(), m.Sender)
}

// ProtoMessage marks KemRegistryMsg as a protobuf message.
func (*KemRegistryMsg) ProtoMessage() {}

// Marshal encodes the message (the Any's value bytes).
func (m *KemRegistryMsg) Marshal() ([]byte, error) {
	if m.typeURL == MsgRegisterKemKeyTypeURL {
		return qoresign.Concat(
			qoresign.StringField(1, m.Sender),
			qoresign.VarintField(2, uint64(m.AlgorithmID)),
			qoresign.LenField(3, m.PublicKey),
		), nil
	}
	if m.typeURL == MsgRemoveKemKeyTypeURL {
		return qoresign.StringField(1, m.Sender), nil
	}
	return nil, errorf(CodeInvalidArgument, "not a KEM registry message")
}

// Any is the encoded form, as BuildRegisterKemKeyMessage / BuildRemoveKemKeyMessage return it.
func (m *KemRegistryMsg) Any() qoresign.Any {
	v, _ := m.Marshal()
	return qoresign.Any{TypeURL: m.typeURL, Value: v}
}

// KemRegistryErrors are the errors of the KEM key registry (codespace "pqc").
var KemRegistryErrors = map[uint32]string{
	250: "the KEM key registry is not enabled on this chain yet",
	251: "invalid KEM public key",
	252: "no KEM key published for this account",
	253: "this KEM key is already published for this account",
	254: "publishing a KEM key needs a registered post-quantum signature key",
}

// DescribeKemRegistryError explains a refusal of a registry transaction; ok is false when it is not one.
func DescribeKemRegistryError(codespace string, code uint32) (string, bool) {
	if codespace != "pqc" {
		return "", false
	}
	s, ok := KemRegistryErrors[code]
	return s, ok
}
