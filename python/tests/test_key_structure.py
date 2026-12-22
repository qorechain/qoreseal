# SPDX-License-Identifier: Apache-2.0
#
# The key structure rule (version 2) against vectors/key-structure-v2.json:
# ML-KEM-1024 encapsulation keys and the ML-DSA-87 key a card is verified against.

import json
from pathlib import Path

import qoreseal as qs

ROOT = Path(__file__).resolve().parents[2]
KEYS = json.loads((ROOT / "vectors" / "key-structure-v2.json").read_text(encoding="utf-8"))["vectors"]
V = json.loads((ROOT / "vectors" / "qoreseal-v2.json").read_text(encoding="utf-8"))
TEXT = "the key's public vector is not the shape an honest key generation produces"


def error_of(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except qs.QoreSealError as e:
        return e
    return None


def test_mlkem_keys_follow_the_rule():
    seen = 0
    for k in KEYS:
        if k["Algorithm"] != "ML-KEM-1024":
            continue
        seen += 1
        e = error_of(qs.validate_mlkem_public_key, bytes.fromhex(k["PublicKey"]))
        if not k["WeakV2"]:
            assert e is None, k["Name"]
            continue
        assert e is not None and e.code == "INVALID_KEY", k["Name"]
        if not k["WeakV1"]:
            assert TEXT in str(e), k["Name"]
    assert seen > 0


def test_card_pq_key_follows_the_rule():
    c = V["card"]
    sk = qs.derive_seal_keys(c["mnemonic"])
    seen = 0
    for k in KEYS:
        if k["Algorithm"] != "ML-DSA-87":
            continue
        seen += 1
        e = error_of(
            qs.verify_recipient_card,
            json.dumps(c["card"]),
            V["chainId"],
            bytes.fromhex(k["PublicKey"]),
            sk.mlkem_public_key,
            address=c["address"],
        )
        assert e is not None and e.code == "CARD_INVALID", k["Name"]
        assert (TEXT in str(e)) == k["WeakV2"], k["Name"]
    assert seen > 0
