# Test vectors

`qoreseal-v2.json` is generated from the TypeScript implementation (`pnpm build && pnpm vectors`) and checked by the TypeScript, Rust, Go, Swift, Kotlin and Python test suites. It covers envelope version 2, which adds a key commitment to the header (spec section 5.7). A change to the file is a change to the wire format: add a new file with a new version instead of editing this one.

`qoreseal-v1.json` is frozen: it describes envelope version 1 and is no longer edited or regenerated. Its envelopes are copied into the `legacyV1` section of `qoreseal-v2.json`, so every implementation keeps checking that version 1 envelopes still open.

`key-structure-v2.json` holds public keys (ML-KEM-1024, ML-DSA-87, ML-DSA-65) with the verdict of the key structure rule, versions 1 and 2 (`WeakV1`, `WeakV2`, spec section 4), computed by the chain's own functions; for ML-DSA-87 also the SHA-256 of the key structure probe signature and whether it verifies. It is checked by the TypeScript, Rust, Go and Python test suites and is not regenerated.

All keys are test keys: seeds come from SHAKE256 of fixed labels, the card account from the public BIP-39 test mnemonic (`abandon ... about`). Never send funds to these accounts or encrypt real data to these keys.

| Field | Contents |
|---|---|
| `keys` | three key pairs from 32-byte seeds: ML-KEM-1024 public key, SHA3-256 of the secret key, X25519 keys |
| `mnemonicSeeds` | seeds derived from a mnemonic, passphrase (one in NFC form, to check NFKD normalization) and index |
| `encapsulation` | ML-KEM-1024 encapsulation with explicit randomness `m`: ciphertext and shared secret |
| `x25519`, `hybrid` | the X25519 agreement and the combined hybrid secret |
| `kdf` | HKDF info strings and derived keys, with and without salt |
| `hint` | a recipient hint |
| `envelopes` | single and multi-recipient envelopes in both modes (one anonymous) with the exact entropy consumed, binary and text forms |
| `negative`, `textNegative` | mutations of the envelopes (or wrong keys, chain ids, purposes, AAD) and the error code every implementation must report |
| `keyCommitment` | the commitment label, a salt, a data key and their commitment |
| `lowOrderX25519` | X25519 public keys of order 1, 2, 4 or 8, in several encodings, that must be refused with `INVALID_KEY` |
| `committing` | a version 2 envelope whose second entry wraps a data key the header does not commit to: the first key opens it, the second gets `DECRYPTION_FAILED` |
| `legacyV1` | the version 1 envelopes and epoch envelope, which must still open, and `nonCommitting`, a version 1 envelope that opens to two different plaintexts for two recipients |
| `card` | recipient card fields, signed text and the signed card (QoreSign message signature, deterministic), the account's ML-DSA-87 public key, and cards that must be refused |
| `registry` | encoded `MsgRegisterKEMKey` and `MsgRemoveKEMKey` |
| `epoch` | an epoch key payload and its envelope to two members |
| `batch` | an encrypted batch blob with its commitments |
| `sizes` | envelope sizes for the spec's size table |

All byte strings are lowercase hex. The entropy order is in the specification, section 9.
