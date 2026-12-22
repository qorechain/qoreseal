// SPDX-License-Identifier: Apache-2.0
//
// The key structure rule (version 2) against vectors/key-structure-v2.json,
// through the public API: ML-KEM-1024 encapsulation keys and the ML-DSA-87
// key a recipient card is verified against.

use qoreseal::*;
use serde_json::Value;

fn file(name: &str) -> Value {
    let path = format!("{}/../../vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("vectors file")).expect("JSON")
}

fn s(v: &Value) -> &str {
    v.as_str().expect("string")
}

const TEXT: &str = "the key's public vector is not the shape an honest key generation produces";

#[test]
fn mlkem_keys_follow_the_rule() {
    let f = file("key-structure-v2.json");
    let mut seen = 0;
    for k in f["vectors"].as_array().unwrap() {
        if s(&k["Algorithm"]) != "ML-KEM-1024" {
            continue;
        }
        seen += 1;
        let name = s(&k["Name"]);
        let pub_key = hex::decode(s(&k["PublicKey"])).unwrap();
        let weak = k["WeakV2"].as_bool().unwrap();
        let recipients = [SealRecipient {
            mlkem_public_key: pub_key.clone(),
            x25519_public_key: None,
        }];
        let mut args = SealArgs::new("qorechain-diana", "test", &recipients, b"x");
        args.mode = SealMode::Mlkem;
        let results = [
            validate_mlkem_public_key(&pub_key).err(),
            mlkem_encapsulate(&pub_key).err(),
            seal(&args).err(),
        ];
        for r in &results {
            match (weak, r) {
                (false, None) => {}
                (true, Some(e)) => assert_eq!(e.code(), "INVALID_KEY", "{name}"),
                _ => panic!("{name}: weak = {weak}, got {r:?}"),
            }
        }
        if weak && !k["WeakV1"].as_bool().unwrap() {
            let msg = results[0].as_ref().unwrap().to_string();
            assert!(msg.contains(TEXT), "{name}: {msg}");
        }
    }
    assert!(seen > 0);
}

#[test]
fn card_pq_key_follows_the_rule() {
    let v = file("qoreseal-v2.json");
    let c = &v["card"];
    let seal_keys = derive_seal_keys(
        s(&c["mnemonic"]),
        "",
        c["sealKeysIndex"].as_u64().unwrap() as u32,
    )
    .unwrap();
    let card = RecipientCard::from_json(&c["card"].to_string()).unwrap();
    let f = file("key-structure-v2.json");
    let mut seen = 0;
    for k in f["vectors"].as_array().unwrap() {
        if s(&k["Algorithm"]) != "ML-DSA-87" {
            continue;
        }
        seen += 1;
        let name = s(&k["Name"]);
        let pq = hex::decode(s(&k["PublicKey"])).unwrap();
        let err = verify_recipient_card(&VerifyCardArgs {
            card: &card,
            chain_id: s(&v["chainId"]),
            address: Some(s(&c["address"])),
            pq_public_key: &pq,
            mlkem_public_key: &seal_keys.mlkem_public_key,
        })
        .unwrap_err();
        assert_eq!(err.code(), "CARD_INVALID", "{name}");
        // A key of the right shape reaches the signature check (and fails it:
        // the card was signed with another key); a weak key is refused first.
        assert_eq!(
            err.to_string().contains(TEXT),
            k["WeakV2"].as_bool().unwrap(),
            "{name}: {err}"
        );
    }
    assert!(seen > 0);
}
