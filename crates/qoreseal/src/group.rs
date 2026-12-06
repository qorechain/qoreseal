// SPDX-License-Identifier: Apache-2.0
//
// Epoch keys for private groups and sidechains (spec section 8.1): one shared
// 32-byte key per epoch, replaced and sealed to the current members on every
// membership change.

use std::collections::BTreeMap;
use std::fmt;

use crate::constants::{SealMode, DATA_KEY_LENGTH, MAX_RECIPIENTS};
use crate::envelope::{open, seal_with, SealArgs};
use crate::errors::{Error, Result};
use crate::keys::{
    validate_mlkem_public_key, validate_x25519_public_key, SealKeyPair, SealRecipient,
};
use crate::util::{require_len, Entropy, SystemEntropy};

/// `"QSEK"`.
pub const EPOCH_KEY_MAGIC: [u8; 4] = *b"QSEK";
pub const EPOCH_KEY_VERSION: u8 = 1;
pub const EPOCH_KEY_PAYLOAD_LENGTH: usize = 45;

/// An epoch number (from 1) and its 32-byte key.
#[derive(Clone, PartialEq, Eq)]
pub struct EpochKey {
    pub epoch: u64,
    pub key: Vec<u8>,
}

impl fmt::Debug for EpochKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EpochKey")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// The 45-byte payload that carries an epoch key inside an envelope.
pub fn encode_epoch_key(k: &EpochKey) -> Result<Vec<u8>> {
    if k.epoch == 0 {
        return Err(Error::InvalidArgument("epochs start at 1".into()));
    }
    require_len(&k.key, DATA_KEY_LENGTH, "epoch key")?;
    let mut out = Vec::with_capacity(EPOCH_KEY_PAYLOAD_LENGTH);
    out.extend_from_slice(&EPOCH_KEY_MAGIC);
    out.push(EPOCH_KEY_VERSION);
    out.extend_from_slice(&k.epoch.to_be_bytes());
    out.extend_from_slice(&k.key);
    Ok(out)
}

pub fn decode_epoch_key(payload: &[u8]) -> Result<EpochKey> {
    if payload.len() != EPOCH_KEY_PAYLOAD_LENGTH || payload[..4] != EPOCH_KEY_MAGIC {
        return Err(Error::MalformedEnvelope(
            "the envelope does not carry an epoch key".into(),
        ));
    }
    if payload[4] != EPOCH_KEY_VERSION {
        return Err(Error::UnsupportedVersion(format!(
            "unsupported epoch key version {}",
            payload[4]
        )));
    }
    let epoch = u64::from_be_bytes(payload[5..13].try_into().expect("8 bytes"));
    if epoch == 0 {
        return Err(Error::MalformedEnvelope("epoch 0 is not valid".into()));
    }
    Ok(EpochKey {
        epoch,
        key: payload[13..].to_vec(),
    })
}

/// Seal an epoch key to the members of a group.
pub fn seal_epoch_key(
    chain_id: &str,
    purpose: &str,
    epoch_key: &EpochKey,
    recipients: &[SealRecipient],
    mode: SealMode,
) -> Result<Vec<u8>> {
    let payload = encode_epoch_key(epoch_key)?;
    let mut args = SealArgs::new(chain_id, purpose, recipients, &payload);
    args.mode = mode;
    seal_with(&args, &mut SystemEntropy)
}

/// Open an epoch key sealed with [`seal_epoch_key`] or by an [`EpochKeyManager`].
pub fn open_epoch_key(
    chain_id: &str,
    purpose: &str,
    envelope: &[u8],
    keys: &SealKeyPair,
) -> Result<EpochKey> {
    decode_epoch_key(&open(chain_id, purpose, envelope, keys, &[])?)
}

/// What a membership change produced: the new epoch and its key sealed to the current members.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochRotation {
    pub epoch: u64,
    /// Envelope for the members; `None` when the group has no members left.
    pub envelope: Option<Vec<u8>>,
    pub members: Vec<String>,
}

/// Keeps the epoch keys of a group on the operator's side. Every membership
/// change starts a new epoch with a fresh random key; removed members cannot
/// read later epochs, new members cannot read earlier ones.
pub struct EpochKeyManager {
    chain_id: String,
    purpose: String,
    mode: SealMode,
    members: Vec<(String, SealRecipient)>,
    keys: BTreeMap<u64, Vec<u8>>,
    current: u64,
}

impl fmt::Debug for EpochKeyManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EpochKeyManager")
            .field("purpose", &self.purpose)
            .field("epoch", &self.current)
            .field("members", &self.members())
            .finish_non_exhaustive()
    }
}

impl EpochKeyManager {
    /// A manager at epoch 1 (or at the last epoch of `history`, oldest first).
    pub fn new(
        chain_id: &str,
        purpose: &str,
        mode: SealMode,
        members: Vec<(String, SealRecipient)>,
        history: Vec<EpochKey>,
    ) -> Result<Self> {
        crate::constants::check_chain_id(chain_id)?;
        crate::constants::check_purpose(purpose)?;
        let mut m = Self {
            chain_id: chain_id.to_owned(),
            purpose: purpose.to_owned(),
            mode,
            members: Vec::new(),
            keys: BTreeMap::new(),
            current: 0,
        };
        for (id, r) in members {
            m.members = m.with_member(&id, r)?;
        }
        for k in history {
            require_len(&k.key, DATA_KEY_LENGTH, "epoch key")?;
            if k.epoch <= m.current {
                return Err(Error::InvalidArgument(
                    "history must be in increasing epoch order".into(),
                ));
            }
            m.current = k.epoch;
            m.keys.insert(k.epoch, k.key);
        }
        if m.current == 0 {
            m.new_epoch(&mut SystemEntropy)?;
        }
        Ok(m)
    }

    fn check_member(&self, id: &str, r: &SealRecipient) -> Result<()> {
        if id.is_empty() {
            return Err(Error::InvalidArgument(
                "member id must be a non-empty string".into(),
            ));
        }
        validate_mlkem_public_key(&r.mlkem_public_key)?;
        if self.mode == SealMode::Hybrid {
            let Some(x) = &r.x25519_public_key else {
                return Err(Error::RecipientNeedsX25519(format!(
                    "member {id} has no X25519 key; use SealMode::Mlkem or a recipient card"
                )));
            };
            validate_x25519_public_key(x)?;
        }
        Ok(())
    }

    /// `members` with `id` added or replaced, checked; `self` is not changed.
    fn with_member(&self, id: &str, r: SealRecipient) -> Result<Vec<(String, SealRecipient)>> {
        self.check_member(id, &r)?;
        let mut members = self.members.clone();
        if let Some(slot) = members.iter_mut().find(|(m, _)| m == id) {
            slot.1 = r;
            return Ok(members);
        }
        if members.len() >= MAX_RECIPIENTS {
            return Err(Error::InvalidArgument(format!(
                "a group has at most {MAX_RECIPIENTS} members"
            )));
        }
        members.push((id.to_owned(), r));
        Ok(members)
    }

    fn new_epoch(&mut self, entropy: &mut dyn Entropy) -> Result<()> {
        self.current += 1;
        let key = entropy.take(DATA_KEY_LENGTH)?;
        self.keys.insert(self.current, key);
        Ok(())
    }

    /// Start a new epoch for `members`: draw its key and seal it to them, then
    /// change the state only once everything succeeded. On an error the
    /// manager is unchanged (same members, same epoch, same keys).
    fn change(
        &mut self,
        members: Vec<(String, SealRecipient)>,
        entropy: &mut dyn Entropy,
    ) -> Result<EpochRotation> {
        let next = EpochKey {
            epoch: self.current + 1,
            key: entropy.take(DATA_KEY_LENGTH)?,
        };
        let envelope = if members.is_empty() {
            None
        } else {
            let recipients: Vec<SealRecipient> = members.iter().map(|(_, r)| r.clone()).collect();
            let payload = encode_epoch_key(&next)?;
            let mut args = SealArgs::new(&self.chain_id, &self.purpose, &recipients, &payload);
            args.mode = self.mode;
            Some(seal_with(&args, entropy)?)
        };
        self.members = members;
        self.current = next.epoch;
        self.keys.insert(next.epoch, next.key);
        Ok(EpochRotation {
            epoch: self.current,
            envelope,
            members: self.members(),
        })
    }

    /// The current epoch number.
    pub fn epoch(&self) -> u64 {
        self.current
    }

    pub fn current_key(&self) -> EpochKey {
        EpochKey {
            epoch: self.current,
            key: self.keys[&self.current].clone(),
        }
    }

    /// The key of an epoch this manager knows.
    pub fn key_for(&self, epoch: u64) -> Option<Vec<u8>> {
        self.keys.get(&epoch).cloned()
    }

    /// Every epoch key, oldest first. Store it encrypted: it opens every batch of the group.
    pub fn export_keys(&self) -> Vec<EpochKey> {
        self.keys
            .iter()
            .map(|(epoch, key)| EpochKey {
                epoch: *epoch,
                key: key.clone(),
            })
            .collect()
    }

    pub fn members(&self) -> Vec<String> {
        self.members.iter().map(|(id, _)| id.clone()).collect()
    }

    /// The current epoch key sealed to the current members.
    pub fn distribution(&self) -> Result<Vec<u8>> {
        if self.members.is_empty() {
            return Err(Error::InvalidArgument("the group has no members".into()));
        }
        let recipients: Vec<SealRecipient> = self.members.iter().map(|(_, r)| r.clone()).collect();
        seal_epoch_key(
            &self.chain_id,
            &self.purpose,
            &self.current_key(),
            &recipients,
            self.mode,
        )
    }

    /// Start a new epoch without a membership change (for example on a schedule).
    pub fn rotate(&mut self) -> Result<EpochRotation> {
        self.change(self.members.clone(), &mut SystemEntropy)
    }

    /// Add or replace a member and start a new epoch.
    pub fn add_member(&mut self, id: &str, recipient: SealRecipient) -> Result<EpochRotation> {
        let members = self.with_member(id, recipient)?;
        self.change(members, &mut SystemEntropy)
    }

    /// Remove a member and start a new epoch it cannot read.
    pub fn remove_member(&mut self, id: &str) -> Result<EpochRotation> {
        let mut members = self.members.clone();
        members.retain(|(m, _)| m != id);
        if members.len() == self.members.len() {
            return Err(Error::InvalidArgument(format!("no member {id:?}")));
        }
        self.change(members, &mut SystemEntropy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::seal_keys_from_seed;

    struct Limited(usize);

    impl Entropy for Limited {
        fn deterministic(&self) -> bool {
            false
        }
        fn take(&mut self, n: usize) -> Result<Vec<u8>> {
            if self.0 < n {
                return Err(Error::InvalidArgument("entropy exhausted".into()));
            }
            self.0 -= n;
            Ok(vec![7u8; n])
        }
    }

    fn member(i: u8) -> SealRecipient {
        seal_keys_from_seed(&[i; 32]).unwrap().recipient()
    }

    fn state(m: &EpochKeyManager) -> (u64, Vec<String>, Vec<EpochKey>) {
        (m.epoch(), m.members(), m.export_keys())
    }

    #[test]
    fn a_failed_membership_change_leaves_the_group_unchanged() {
        let mut m = EpochKeyManager::new(
            "qorechain-diana",
            "epoch-key:demo-rollup",
            SealMode::Hybrid,
            vec![("alice".into(), member(1)), ("carol".into(), member(3))],
            vec![],
        )
        .unwrap();
        let before = state(&m);

        // A member whose X25519 key is a low-order point.
        let mut low = member(2);
        let mut point = vec![0u8; 32];
        point[0] = 1;
        low.x25519_public_key = Some(point);
        assert_eq!(
            m.add_member("mallory", low).unwrap_err().code(),
            "INVALID_KEY"
        );
        assert_eq!(state(&m), before);

        // Sealing fails after the next epoch key was drawn.
        let with_bob = m.with_member("bob", member(2)).unwrap();
        let same = m.members.clone();
        let without_alice: Vec<_> = m
            .members
            .iter()
            .filter(|(id, _)| id != "alice")
            .cloned()
            .collect();
        for members in [with_bob, same, without_alice] {
            assert!(m.change(members, &mut Limited(DATA_KEY_LENGTH)).is_err());
            assert_eq!(state(&m), before);
        }
    }
}
