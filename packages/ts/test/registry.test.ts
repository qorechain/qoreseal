// SPDX-License-Identifier: Apache-2.0
//
// The KEM registry builders return the message as an object ({ typeUrl,
// value: { sender, algorithmId, publicKey } }), the shape a cosmjs registry,
// and so the @qorechain/sdk TxClient, encodes. encodeKemRegistryMessage gives
// the protobuf Any for QoreSign signHybrid.

import { Registry, type GeneratedType } from "@cosmjs/proto-signing";
import { BinaryReader, BinaryWriter } from "cosmjs-types/binary";
import { TxBody } from "cosmjs-types/cosmos/tx/v1beta1/tx";
import { describe, expect, it } from "vitest";
import * as qs from "../src/index.js";

const MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

// The chain's messages as ts-proto generates them (what @qorechain/sdk
// registers), written out here from qorechain/pqc/v1/tx.proto.
interface MsgRegisterKEMKey { sender: string; algorithmId: number; publicKey: Uint8Array }
const MsgRegisterKEMKey = {
  encode(m: MsgRegisterKEMKey, w: BinaryWriter = BinaryWriter.create()): BinaryWriter {
    if (m.sender !== "") w.uint32(10).string(m.sender);
    if (m.algorithmId !== 0) w.uint32(16).uint32(m.algorithmId);
    if (m.publicKey.length !== 0) w.uint32(26).bytes(m.publicKey);
    return w;
  },
  decode(input: Uint8Array): MsgRegisterKEMKey {
    const r = new BinaryReader(input);
    const m: MsgRegisterKEMKey = { sender: "", algorithmId: 0, publicKey: new Uint8Array() };
    while (r.pos < r.len) {
      const tag = r.uint32();
      if (tag >>> 3 === 1) m.sender = r.string();
      else if (tag >>> 3 === 2) m.algorithmId = r.uint32();
      else if (tag >>> 3 === 3) m.publicKey = r.bytes();
      else r.skipType(tag & 7);
    }
    return m;
  },
  fromPartial(o: Partial<MsgRegisterKEMKey>): MsgRegisterKEMKey {
    return { sender: o.sender ?? "", algorithmId: o.algorithmId ?? 0, publicKey: o.publicKey ?? new Uint8Array() };
  },
};
interface MsgRemoveKEMKey { sender: string }
const MsgRemoveKEMKey = {
  encode(m: MsgRemoveKEMKey, w: BinaryWriter = BinaryWriter.create()): BinaryWriter {
    if (m.sender !== "") w.uint32(10).string(m.sender);
    return w;
  },
  decode(input: Uint8Array): MsgRemoveKEMKey {
    const r = new BinaryReader(input);
    const m: MsgRemoveKEMKey = { sender: "" };
    while (r.pos < r.len) {
      const tag = r.uint32();
      if (tag >>> 3 === 1) m.sender = r.string();
      else r.skipType(tag & 7);
    }
    return m;
  },
  fromPartial(o: Partial<MsgRemoveKEMKey>): MsgRemoveKEMKey {
    return { sender: o.sender ?? "" };
  },
};

const registry = new Registry([
  [qs.MSG_REGISTER_KEM_KEY_TYPE_URL, MsgRegisterKEMKey as unknown as GeneratedType],
  [qs.MSG_REMOVE_KEM_KEY_TYPE_URL, MsgRemoveKEMKey as unknown as GeneratedType],
]);

describe("KEM registry messages", () => {
  const keys = qs.deriveSealKeys({ mnemonic: MNEMONIC });
  const sender = "qor19rl4cm2hmr8afy4kldpxz3fka4jguq0agt672h";

  it("register: an EncodeObject the SDK registry encodes to the same bytes", () => {
    const msg = qs.buildRegisterKemKeyMessage({ sender, mlkemPublicKey: keys.mlkemPublicKey });
    expect(msg.typeUrl).toBe("/qorechain.pqc.v1.MsgRegisterKEMKey");
    expect(msg.value.sender).toBe(sender);
    expect(msg.value.algorithmId).toBe(qs.ALGORITHM_ML_KEM_1024);
    expect(hex(msg.value.publicKey)).toBe(hex(keys.mlkemPublicKey));
    const viaRegistry = registry.encodeAsAny(msg);
    const own = qs.encodeKemRegistryMessage(msg);
    expect(viaRegistry.typeUrl).toBe(own.typeUrl);
    expect(hex(viaRegistry.value)).toBe(hex(own.value));
    // A tx body built by the registry carries the same message.
    const body = registry.encodeTxBody({ messages: [msg], memo: "" });
    expect(hex(TxBody.decode(body).messages[0]!.value)).toBe(hex(own.value));
  });

  it("remove: an EncodeObject the SDK registry encodes to the same bytes", () => {
    const msg = qs.buildRemoveKemKeyMessage({ sender });
    expect(msg).toEqual({ typeUrl: "/qorechain.pqc.v1.MsgRemoveKEMKey", value: { sender } });
    expect(hex(registry.encodeAsAny(msg).value)).toBe(hex(qs.encodeKemRegistryMessage(msg).value));
  });

  it("normalises the sender to its bech32 form", () => {
    const msg = qs.buildRemoveKemKeyMessage({ sender: sender.toUpperCase() });
    expect(msg.value.sender).toBe(sender);
  });

  it("encodeKemRegistryMessage checks what it encodes", () => {
    const code = (f: () => unknown) => {
      try { f(); } catch (e) { return (e as qs.QoreSealError).code; }
      return undefined;
    };
    const good = qs.buildRegisterKemKeyMessage({ sender, mlkemPublicKey: keys.mlkemPublicKey });
    expect(code(() => qs.encodeKemRegistryMessage({ ...good, value: { ...good.value, publicKey: new Uint8Array(10) } }))).toBe("INVALID_KEY");
    expect(code(() => qs.encodeKemRegistryMessage({ ...good, value: { ...good.value, algorithmId: 1 } }))).toBe("INVALID_ARGUMENT");
    expect(code(() => qs.encodeKemRegistryMessage({ ...good, value: { ...good.value, sender: "nope" } }))).toBe("INVALID_ARGUMENT");
    expect(code(() => qs.encodeKemRegistryMessage({ typeUrl: "/x.Y", value: { sender } } as never))).toBe("INVALID_ARGUMENT");
  });

  it("the encoded Any goes straight into a TxBody for QoreSign signHybrid", () => {
    const any = qs.encodeKemRegistryMessage(qs.buildRemoveKemKeyMessage({ sender }));
    const body = TxBody.decode(TxBody.encode(TxBody.fromPartial({ messages: [any] })).finish());
    expect(body.messages[0]!.typeUrl).toBe(qs.MSG_REMOVE_KEM_KEY_TYPE_URL);
    expect(hex(body.messages[0]!.value)).toBe(hex(any.value));
  });
});
