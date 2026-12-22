// SPDX-License-Identifier: Apache-2.0
//
// The key structure rule (version 2) against vectors/key-structure-v2.json.

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { sha256 } from "@noble/hashes/sha2.js";
import { describe, expect, it } from "vitest";
import * as qs from "../src/index.js";
import {
  KEY_STRUCTURE_PROBE_MESSAGE,
  WEAK_KEY_STRUCTURE_TEXT,
  hasWeakKeyStructure,
  hasWeakKeyStructureV1,
  structureProbeSignatureMlDsa87,
  structureProbeVerifiesMlDsa87,
} from "../src/keystructure.js";
import { codeOf, vectors as v } from "./helpers.js";

interface KeyStructureVector {
  Name: string;
  Algorithm: "ML-DSA-87" | "ML-DSA-65" | "ML-KEM-1024";
  PublicKey: string;
  WeakV1: boolean;
  WeakV2: boolean;
  ProbeVerifies?: boolean;
  ProbeSignatureSha256?: string;
}

const here = dirname(fileURLToPath(import.meta.url));
const file = JSON.parse(readFileSync(join(here, "../../../vectors/key-structure-v2.json"), "utf8")) as {
  probeMessage: string;
  vectors: KeyStructureVector[];
};

function messageOf(fn: () => unknown): string {
  try {
    fn();
  } catch (err) {
    return (err as Error).message;
  }
  return "";
}

describe("key structure rule", () => {
  it("uses the shared probe message", () => {
    expect(file.vectors.length).toBeGreaterThan(0);
    expect(new TextDecoder().decode(KEY_STRUCTURE_PROBE_MESSAGE)).toBe(file.probeMessage);
  });

  for (const k of file.vectors) {
    it(`judges ${k.Name}`, () => {
      const pub = qs.fromHex(k.PublicKey);
      expect(hasWeakKeyStructureV1(k.Algorithm, pub)).toBe(k.WeakV1);
      expect(hasWeakKeyStructure(k.Algorithm, pub)).toBe(k.WeakV2);
      if (k.Algorithm === "ML-DSA-87") {
        const sig = structureProbeSignatureMlDsa87(pub, KEY_STRUCTURE_PROBE_MESSAGE);
        expect(sig.length).toBe(4627);
        expect(qs.toHex(sha256(sig))).toBe(k.ProbeSignatureSha256);
        expect(structureProbeVerifiesMlDsa87(pub)).toBe(k.ProbeVerifies);
      }
    });
  }

  for (const k of file.vectors.filter((x) => x.Algorithm === "ML-KEM-1024")) {
    it(`${k.WeakV2 ? "refuses" : "accepts"} the ML-KEM-1024 key ${k.Name}`, () => {
      const pub = qs.fromHex(k.PublicKey);
      const seal = () =>
        qs.seal({ chainId: "qorechain-diana", purpose: "test", mode: "mlkem", recipients: [{ mlkemPublicKey: pub }], plaintext: new Uint8Array([1]) });
      if (!k.WeakV2) {
        expect(codeOf(() => qs.validateMlkemPublicKey(pub))).toBe("none");
        expect(codeOf(() => qs.mlkemEncapsulate(pub))).toBe("none");
        expect(codeOf(seal)).toBe("none");
        return;
      }
      expect(codeOf(() => qs.validateMlkemPublicKey(pub))).toBe("INVALID_KEY");
      expect(codeOf(() => qs.mlkemEncapsulate(pub))).toBe("INVALID_KEY");
      expect(codeOf(seal)).toBe("INVALID_KEY");
      if (!k.WeakV1) expect(messageOf(() => qs.validateMlkemPublicKey(pub))).toContain(WEAK_KEY_STRUCTURE_TEXT);
    });
  }

  it("refuses a card verified against an ML-DSA-87 key of the wrong shape", () => {
    const c = v.card;
    const sealKeys = qs.deriveSealKeys({ mnemonic: c.mnemonic, index: c.sealKeysIndex });
    for (const k of file.vectors.filter((x) => x.Algorithm === "ML-DSA-87" && x.WeakV2)) {
      const verify = () =>
        qs.verifyRecipientCard({
          card: c.card,
          chainId: v.chainId,
          address: c.address,
          pqPublicKey: qs.fromHex(k.PublicKey),
          mlkemPublicKey: sealKeys.mlkemPublicKey,
        });
      expect(codeOf(verify), k.Name).toBe("CARD_INVALID");
      expect(messageOf(verify), k.Name).toContain(WEAK_KEY_STRUCTURE_TEXT);
    }
  });
});
