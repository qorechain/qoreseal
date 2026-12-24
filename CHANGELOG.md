# Changelog

All notable changes are listed here. Versions follow [Semantic Versioning](https://semver.org); before 1.0, a minor version may contain breaking changes, which are always called out.

## [0.2.3] - 2026-12-25

### Behaviour changes

- Rust: building the crate now needs Rust 1.89 or later (1.88 before). The crate declares it with `rust-version = "1.89"`.
- x86_64 processors without AVX (and Rosetta 2, which does not announce it by default) now compute the authentication tag of an envelope in software: sealing and opening run at less than half the previous speed there, about 2.3 times slower. x86_64 processors with AVX get about twice the previous speed. This applies to Rust, Python, Swift, Kotlin and Android; the TypeScript and Go packages are not affected.

### Changed

- Rust, Python, Swift, Kotlin and Android: on 64-bit ARM (Apple Silicon, iPhone, arm64 Linux and Android) sealing and opening now use the processor's AES and carry-less multiplication instructions. Up to 0.2.2 these builds always ran the portable software code, about 120 MB per second of processor time on an Apple M5 Max; the Rust crate now does about 3,400 MB on the same machine. Processors without the instructions still get the software code: the choice is made at run time and needs no build flag. Envelopes are unchanged, byte for byte. 32-bit ARM Android has no hardware path. The Python package gains little on large payloads, because its time goes into copying the bytes to the native library. The TypeScript and Go packages are not affected.
- Dependency updates (Rust, Python, Swift, Kotlin and Android), including QoreSign 0.3.3. Keys, signatures and cards are unchanged, byte for byte. TypeScript and Go stay on QoreSign 0.3.2.
- The Rust crate and the TypeScript package now state the lowest version of each dependency they work with (Cargo default requirements such as `0.11.1`, npm ranges such as `^2.4.0`) instead of one exact version, so applications can take newer compatible releases of those libraries without waiting for a QoreSeal release. The committed `Cargo.lock` and `pnpm-lock.yaml` still fix the versions that our own builds and tests use. The TypeScript dependencies on `@qorechain/pqc` and `@qorechain/qoresign` stay exact.

## [0.2.2] - 2026-12-22

### Behaviour changes

- TypeScript: `buildRegisterKemKeyMessage` and `buildRemoveKemKeyMessage` return the message as an object, `{ typeUrl, value: { sender, algorithmId, publicKey } }` (remove: `value: { sender }`), instead of an encoded `Any`. That is the shape the `@qorechain/sdk` `TxClient` encodes, so the result can be passed to it as it is; the encoded `Any` could not (the SDK read no fields from the bytes and the node refused the transaction). Code that put the result into a transaction body by hand (QoreSign `signHybrid`) wraps it in `encodeKemRegistryMessage(...)`, which returns the same bytes as before.
- ML-KEM-1024 encapsulation keys must pass the key structure rule (version 2), the rule the chain applies at registration: every polynomial of `t_hat`, and of `t = NTT^-1(t_hat)`, needs the spread of coefficients an honest key generation produces. Other keys are refused with `INVALID_KEY` when validating, encapsulating, sealing, building or verifying a card, adding a group member and building a registry message. Keys from an honest key generation are never refused.
- Verifying a recipient card refuses, with `CARD_INVALID`, an ML-DSA-87 key that fails the key structure rule (version 2): the `t1` coefficient bounds, and the key structure probe must not verify.

### Added

- TypeScript: `encodeKemRegistryMessage` (the encoded `Any`, checked first) and the types `RegisterKemKeyMessage`, `RemoveKemKeyMessage`, `KemRegistryMessage`, `MsgRegisterKemKeyValue`, `MsgRemoveKemKeyValue`.
- Go: `NewRegisterKemKeyMsg` and `NewRemoveKemKeyMsg` return a `*KemRegistryMsg`, a message value the QoreChain Go SDK takes as an `sdk.Msg` (for example in `tx.BuildHybridMessages`). It encodes to the same bytes as `BuildRegisterKemKeyMessage` / `BuildRemoveKemKeyMessage`, which are unchanged; `Any()` gives that encoded form.
- `vectors/key-structure-v2.json`: ML-KEM-1024, ML-DSA-87 and ML-DSA-65 keys with the verdict of the key structure rule (versions 1 and 2) and, for ML-DSA-87, the key structure probe, checked in TypeScript, Rust, Go and Python.

### Changed

- Updated to qorechain-pqc 0.2.6 and QoreSign 0.3.2. Rust pins qorechain-pqc =0.2.6 and qorechain-qoresign =0.3.2 and now depends on fips204 =0.5.1 (the key structure probe is checked with the FIPS 204 verifier itself); TypeScript pins @qorechain/pqc 0.2.6 and @qorechain/qoresign 0.3.2; Go requires qorechain-pqc/go v0.2.6 and qoresign/go v0.3.2.

### Documentation

- How to pass the registry messages to the QoreChain SDK in each language: Python takes the encoded message as it is, Rust moves `type_url` and `value` into the SDK's `tx::Message`, and the Java SDK decodes the `Any` into a `TypedMessage`.

## [0.2.1] - 2026-12-17

### Behaviour changes

- Rust code that reaches QoreSign through `qoreseal::qoresign` now gets QoreSign 0.3.x and its API changes from 0.2.0 and 0.3.0. QoreSeal's own API is unchanged.

### Changed

- Updated the post-quantum library to qorechain-pqc 0.2.5 (ML-DSA dependency update, degenerate public keys refused).
- QoreSign dependency moved from 0.1.0 to 0.3.1 in Rust, Go and TypeScript, which the qorechain-pqc update needs. No QoreSeal source changed. The Rust crate re-exports it as `qoreseal::qoresign`; code that calls QoreSign through that path follows the QoreSign 0.2.0 and 0.3.0 changes (see the QoreSign changelog).

## [0.2.0] - 2026-12-15

Envelope version 2. Packages from this version seal version 2 and open both versions; 0.1.x packages cannot open version 2 envelopes, so upgrade the recipients' side first.

### Changed

- Envelopes are written in version 2: the fixed header carries `SHA3-256("qorechain-qoreseal-key-commitment-v2" || salt || dataKey)` (60 bytes instead of 28, so every envelope is 32 bytes larger), and opening accepts only the data key the header commits to. Every recipient of one envelope now reads the same plaintext (spec section 5.7). Version 1 envelopes still open; the specification now states that version 1 multi-recipient envelopes are not key-committing.
- X25519 public keys of order 1, 2, 4 or 8 are refused with `INVALID_KEY` in every encoding, not only the zero key: for recipients, recipient cards and group members.
- `EpochKeyManager` membership changes and rotations are atomic: the next key and its envelope are made first, and a failure (for example a refused member key) leaves the members, the epoch and the keys unchanged.

### Added

- `keyCommitment` / `key_commitment` / `KeyCommitment` and the `keyCommitment` field of a parsed envelope, in every language.
- `vectors/qoreseal-v2.json` with key commitment, low-order key and version 1 compatibility vectors. `vectors/qoreseal-v1.json` is frozen.

## [0.1.0] - 2026-10-27

First release, in TypeScript, Rust, Go, Swift, Kotlin and Python. The construction is pending an external review before 1.0.

### Added

- QoreSeal v1 specification (`spec/qoreseal-v1.md`) and shared test vectors (`vectors/qoreseal-v1.json`), checked byte for byte in every language.
- Key pairs (ML-KEM-1024 and X25519) from a 32-byte seed or a BIP-39 mnemonic and index.
- Envelopes to 1 to 1024 recipients: `hybrid` mode (default, ML-KEM-1024 plus X25519 combined with SHA3-256) and `mlkem` mode (ML-KEM-1024 only, chosen explicitly); HKDF-SHA-256 bound to the chain id and purpose; AES-256-GCM; optional AAD; salted recipient hints or anonymous entries; binary and `qoreseal:` text forms.
- Recipient cards: the X25519 key of the hybrid mode, signed with QoreSign message signing and bound to the account's ML-KEM key on chain.
- `MsgRegisterKEMKey` and `MsgRemoveKEMKey` builders and the registry's error codes (KEM key registry available on testnet; on mainnet from the v3.2.5 upgrade).
- Private groups and sidechains: `EpochKeyManager` (a new epoch key on every membership change, sealed to the current members) and the batch codec with ciphertext and salted plaintext commitments.
- Network helpers (TypeScript and Go): read a KEM key, resolve a recipient with its card, seal to addresses.
- Examples: offline sealing, testnet registration and encryption, a private rollup with three members.
