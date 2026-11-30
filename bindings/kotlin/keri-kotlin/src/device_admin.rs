//! Adding a device to an identity from this device.
//!
//! A device group is an Identity AID whose current keys are the member
//! devices' own keys, at signature and next threshold 1 (peer-equal 1-of-N).
//! A member never hands out a private key: a new member's *public* key is
//! folded into the group by two rotations, because KERI only lets a key
//! become current once its digest was committed in the previous
//! establishment event:
//!
//! * **leg 1** re-reveals what may be revealed and commits the new member;
//! * **leg 2** reveals the new member alongside the existing ones.
//!
//! The operations here sign and save their events locally and then publish
//! them to the identity's witnesses and collect receipts. With no witnesses
//! (tests, witness-less identities) the publishing step is a no-op.
//!
//! Every operation resumes from the KEL, never from local files: a crash
//! between legs leaves the next commitment in the KEL, and running the same
//! call again finishes the job.

use keri_core::event::sections::seal::{EventSeal, Seal};
use keri_core::event::sections::threshold::SignatureThreshold;
use keri_core::event_message::cesr_adapter::{parse_event_type, EventType};
use keri_core::event_message::signed_event_message::{Message, Notice};
use keri_core::prefix::{BasicPrefix, CesrPrimitive, IndexedSignature, SelfSigningPrefix};
use keri_core::state::IdentifierState;
use keri_keyprovider::KeyProviderFactory;
use keri_sdk::advanced::keyprovider_adapter::KeriSigner;
use said::derivation::{HashFunction, HashFunctionCode};
use said::SelfAddressingIdentifier;

use crate::api::{KeriMobileSdk, KeyState};
use crate::error::KeriError;

fn ctl<E: std::fmt::Display>(what: &'static str) -> impl FnOnce(E) -> KeriError {
    move |e| KeriError::Controller(format!("{what}: {e}"))
}

/// Same public key, whatever its CESR code says about transferability.
///
/// A device's own key arrives transferable (it is read from its inception
/// event), while keys committed as next keys are often written
/// non-transferable. Comparing the encodings would miss a key that is
/// there.
pub(crate) fn same_key(a: &BasicPrefix, b: &BasicPrefix) -> bool {
    a.derivative() == b.derivative()
}

pub(crate) fn key_position(keys: &[BasicPrefix], key: &BasicPrefix) -> Option<usize> {
    keys.iter().position(|k| same_key(k, key))
}

/// The digest a next-key commitment holds for `key` in exactly this
/// encoding (`nxt_commitment` hashes the key's CESR text).
pub(crate) fn commitment_of(key: &BasicPrefix) -> SelfAddressingIdentifier {
    let hash: HashFunction = HashFunctionCode::Blake3_256.into();
    hash.derive(key.to_str().as_bytes())
}

/// Position of the commitment `key` matches in `next`, trying the key's
/// own encoding and its transferability twin.
fn committed_position(next: &[SelfAddressingIdentifier], key: &BasicPrefix) -> Option<usize> {
    let twins = encodings_of(key);
    next.iter()
        .position(|d| twins.iter().any(|t| d.verify_binding(t.to_str().as_bytes())))
}

/// `key` in every basic-prefix encoding of its algorithm: transferable
/// and not.
fn encodings_of(key: &BasicPrefix) -> Vec<BasicPrefix> {
    match key {
        BasicPrefix::Ed25519(pk) | BasicPrefix::Ed25519NT(pk) => {
            vec![BasicPrefix::Ed25519(pk.clone()), BasicPrefix::Ed25519NT(pk.clone())]
        }
        BasicPrefix::ECDSAsecp256k1(pk) | BasicPrefix::ECDSAsecp256k1NT(pk) => vec![
            BasicPrefix::ECDSAsecp256k1(pk.clone()),
            BasicPrefix::ECDSAsecp256k1NT(pk.clone()),
        ],
        BasicPrefix::ECDSA256r1(pk) | BasicPrefix::ECDSA256r1NT(pk) => vec![
            BasicPrefix::ECDSA256r1(pk.clone()),
            BasicPrefix::ECDSA256r1NT(pk.clone()),
        ],
        other => vec![other.clone()],
    }
}

/// The encoding of `key` that `next` committed to, if it committed to it.
fn as_committed(next: &[SelfAddressingIdentifier], key: &BasicPrefix) -> Option<BasicPrefix> {
    let pos = committed_position(next, key)?;
    encodings_of(key)
        .into_iter()
        .find(|c| next[pos].verify_binding(c.to_str().as_bytes()))
}

fn witness_threshold(state: &IdentifierState) -> u64 {
    match &state.witness_config.tally {
        SignatureThreshold::Simple(n) => *n,
        _ => state.witness_config.witnesses.len() as u64,
    }
}

fn require_threshold_one(state: &IdentifierState) -> Result<(), KeriError> {
    let simple_one = |t: &SignatureThreshold| matches!(t, SignatureThreshold::Simple(1));
    if !simple_one(&state.current.threshold) || !simple_one(&state.current.next_keys_data.threshold)
    {
        return Err(KeriError::Controller(
            "this identity is not a 1-of-N device group (kt and nt must both be 1); \
             a member cannot be added from one device"
                .into(),
        ));
    }
    Ok(())
}

fn sign(signer: &KeriSigner, bytes: &[u8]) -> Result<SelfSigningPrefix, KeriError> {
    let raw = signer.sign(bytes).map_err(ctl("sign"))?;
    SelfSigningPrefix::new(signer.signing_code(), raw).map_err(ctl("sign"))
}

fn signed_notice_cesr(
    event: keri_core::event_message::msg::KeriEvent<keri_core::event::KeyEvent>,
    sigs: Vec<IndexedSignature>,
) -> Result<String, KeriError> {
    let signed = event.sign(sigs, None, None);
    let bytes = Message::Notice(Notice::Event(signed))
        .to_cesr()
        .map_err(ctl("encode event"))?;
    String::from_utf8(bytes).map_err(ctl("encode event"))
}

impl KeriMobileSdk {
    /// Notify `id`'s witnesses of what it queued and collect their
    /// receipts for `about`. A no-op without witnesses.
    async fn publish_and_collect(
        &self,
        id: &mut keri_sdk::advanced::Identifier,
        signer: &KeriSigner,
        about: &keri_core::prefix::IdentifierPrefix,
        sn_expected: u64,
    ) -> Result<u64, KeriError> {
        let witnesses = id
            .find_state(about)
            .map(|s| s.witness_config.witnesses)
            .unwrap_or_default();
        if witnesses.is_empty() {
            return Ok(id.find_state(about).map_err(ctl("read state"))?.sn);
        }
        id.notify_witnesses().await.map_err(ctl("notify witnesses"))?;
        for witness in &witnesses {
            keri_sdk::advanced::operations::collect_receipts(id, signer, about, witness)
                .await
                .map_err(|e| {
                    KeriError::Controller(format!(
                        "collect receipts from {}: {e}",
                        witness.to_str()
                    ))
                })?;
        }
        let sn = id.find_state(about).map_err(ctl("read state"))?.sn;
        if sn < sn_expected {
            return Err(KeriError::Controller(format!(
                "the event was published but its witnesses have not receipted it \
                 (sn {sn}, expected {sn_expected}); retry once they are reachable"
            )));
        }
        Ok(sn)
    }

    /// The key `member_alias` signs with, as its own inception lists it.
    async fn member_key(&self, member_alias: &str) -> Result<(BasicPrefix, KeriSigner), KeriError> {
        let store = self.open_store()?;
        let id = store
            .load(member_alias)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        let own = id
            .find_state(id.id())
            .map_err(ctl("read member state"))?
            .current
            .public_keys;
        let signer = self.get_signer(member_alias).await?;
        let signer_pk = signer.basic_prefix(true);
        let pk = own
            .into_iter()
            .find(|k| same_key(k, &signer_pk))
            .ok_or_else(|| {
                KeriError::Controller(format!(
                    "{member_alias} signs with a key its own KEL does not list"
                ))
            })?;
        Ok((pk, signer))
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl KeriMobileSdk {
    /// Approve a delegated inception: anchor `dip_cesr`'s seal in its
    /// delegator's KEL with an `ixn`, signed by this device at its own position in
    /// the current key set, and publish it.
    ///
    /// `alias` is the identity alias on the device that created the
    /// identity, or this device's member alias on a device that joined it
    /// (the `ixn` then goes into the group's KEL, which the dip names as
    /// its delegator). Returns the signed `ixn` as CESR, which the
    /// delegatee passes to `finalize_delegation`.
    pub async fn approve_delegation(
        &self,
        alias: String,
        dip_cesr: String,
    ) -> Result<String, KeriError> {
        let dip = match parse_event_type(dip_cesr.as_bytes()).map_err(ctl("parse dip"))? {
            EventType::KeyEvent(ke) => ke,
            _ => return Err(KeriError::Controller("dip is not a key event".into())),
        };
        let seal = Seal::Event(EventSeal::new(
            dip.data.get_prefix(),
            dip.data.get_sn(),
            dip.digest().map_err(ctl("dip digest"))?,
        ));

        let delegator = match &dip.data.event_data {
            keri_core::event::event_data::EventData::Dip(d) => d.delegator.clone(),
            _ => return Err(KeriError::Controller("not a delegated inception".into())),
        };

        let store = self.open_store()?;
        let mut id = store
            .load(&alias)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        // The identity alias anchors in its own KEL; a device that joined
        // the identity anchors in the group's, as one of its members.
        let acting_as_group = id.id() == &delegator;
        let signer = self.get_signer(&alias).await?;
        let state = id
            .find_state(&delegator)
            .map_err(ctl("read delegator state"))?;
        let index = key_position(&state.current.public_keys, &signer.basic_prefix(true))
            .ok_or_else(|| {
                KeriError::Controller(format!(
                    "{alias} signs with a key that is not one of {delegator}'s current keys"
                ))
            })?;

        let ixn = keri_core::actor::event_generator::anchor_with_seal(
            state.clone(),
            &[seal],
            id.keri_version(),
        )
        .map_err(ctl("build ixn"))?;
        let bytes = ixn.encode().map_err(ctl("encode ixn"))?;
        let raw_sig = sign(&signer, &bytes)?;
        let sig = IndexedSignature::new_both_same(raw_sig.clone(), index as u16);
        if acting_as_group {
            id.finalize_anchor_multi(&bytes, vec![sig.clone()])
                .await
                .map_err(ctl("save ixn"))?;
        } else {
            id.finalize_group_event(&bytes, raw_sig, vec![])
                .await
                .map_err(ctl("save ixn"))?;
        }
        self.publish_and_collect(&mut id, &signer, &delegator, state.sn + 1)
            .await?;
        signed_notice_cesr(ixn, vec![sig])
    }

    /// Turn a single-key identity into a 1-of-2 device group of this
    /// device and a joiner.
    ///
    /// `alias` is the single-key identity; `member_alias` is this device's
    /// own (delegated) Device AID, whose key becomes this device's member
    /// key; `joiner_pubkey` is the joining device's key (CESR, read from
    /// its `dip`).
    ///
    /// * leg 1 reveals the identity's committed next key and commits
    ///   `[member key, joiner]`, signed by that next key;
    /// * leg 2 reveals both at `kt = nt = 1`, signed by the member key at
    ///   index 0.
    ///
    /// Afterwards `alias` signs with `member_alias`'s key, and the
    /// identity's own two keys are deleted. Returns the member key (CESR).
    pub async fn migrate_single_to_group(
        &self,
        alias: String,
        member_alias: String,
        joiner_pubkey: String,
    ) -> Result<String, KeriError> {
        let joiner: BasicPrefix = joiner_pubkey
            .parse()
            .map_err(|e| KeriError::Internal(format!("invalid joiner key: {e}")))?;
        let (member_pk, member_signer) = self.member_key(&member_alias).await?;
        if same_key(&member_pk, &joiner) {
            return Err(KeriError::Controller(
                "the joiner's key is this device's own key".into(),
            ));
        }
        let members = vec![member_pk.clone(), joiner.clone()];
        let member_state = self.load_key_state(&member_alias)?;
        let identity_state = self.load_key_state(&alias)?;

        let store = self.open_store()?;
        let mut id = store
            .load(&alias)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        let me = id.id().clone();
        let state = id.find_state(&me).map_err(ctl("read state"))?;
        let current = state.current.public_keys.clone();

        // Already done: repair the key state only.
        if key_position(&current, &member_pk).is_some() && key_position(&current, &joiner).is_some()
        {
            self.adopt_member_key(&alias, &identity_state, &member_state)
                .await?;
            return Ok(member_pk.to_str());
        }
        let next = state.current.next_keys_data.next_keys_hashes();
        let resuming = committed_position(&next, &member_pk).is_some()
            && committed_position(&next, &joiner).is_some();
        if !resuming && current.len() != 1 {
            return Err(KeriError::Controller(format!(
                "{alias} already has {} keys; add the joiner with add_group_member",
                current.len()
            )));
        }

        let mut sn_expected = state.sn;
        if !resuming {
            // Leg 1: the identity's ordinary pre-rotation step, committing
            // the members instead of a fresh next key.
            let factory = self.factory()?;
            let revealed = factory
                .open(&identity_state.next_label)
                .await
                .map_err(|e| KeriError::KeyProvider(e.to_string()))?;
            let revealed_signer = KeriSigner::from(
                revealed as std::sync::Arc<dyn keri_keyprovider::KeyProvider>,
            );
            let revealed_pk = as_committed(&next, &revealed_signer.basic_prefix(false))
                .ok_or_else(|| {
                    KeriError::Controller(format!(
                        "{alias}'s next key '{}' is not the one its KEL commits",
                        identity_state.next_label
                    ))
                })?;
            let leg1 = keri_core::actor::event_generator::rotate(
                state.clone(),
                vec![revealed_pk],
                members.clone(),
                1,
                vec![],
                vec![],
                witness_threshold(&state),
                id.keri_version(),
            )
            .map_err(ctl("build leg 1"))?;
            let sig = sign(&revealed_signer, leg1.as_bytes())?;
            id.finalize_rotate(leg1.as_bytes(), sig)
                .await
                .map_err(ctl("save leg 1"))?;
            sn_expected += 1;
            // With witnesses, leg 1 is only in escrow until they receipt
            // it, and leg 2 is built on the state it makes.
            self.publish_and_collect(&mut id, &revealed_signer, &me, sn_expected)
                .await?;
        }

        // Leg 2: reveal both members, signed by ours at index 0.
        let state = id.find_state(&me).map_err(ctl("read state"))?;
        let next = state.current.next_keys_data.next_keys_hashes();
        let revealed: Vec<BasicPrefix> = members
            .iter()
            .map(|k| {
                as_committed(&next, k).ok_or_else(|| {
                    KeriError::Controller("leg 1 did not commit the members".into())
                })
            })
            .collect::<Result<_, _>>()?;
        let leg2 = keri_core::actor::event_generator::rotate(
            state.clone(),
            revealed.clone(),
            revealed.clone(),
            1,
            vec![],
            vec![],
            witness_threshold(&state),
            id.keri_version(),
        )
        .map_err(ctl("build leg 2"))?;
        let prev_next = committed_position(&next, &member_pk).unwrap_or(0) as u16;
        let sig = IndexedSignature::new_both_diffrent(
            sign(&member_signer, leg2.as_bytes())?,
            0,
            prev_next,
        );
        id.finalize_rotate_multi(leg2.as_bytes(), vec![sig])
            .await
            .map_err(ctl("save leg 2"))?;
        sn_expected += 1;
        self.publish_and_collect(&mut id, &member_signer, &me, sn_expected)
            .await?;
        drop(id);

        self.adopt_member_key(&alias, &identity_state, &member_state)
            .await?;
        Ok(member_pk.to_str())
    }

    /// Add `joiner_pubkey` to the 1-of-N device group `group_aid`, signed
    /// by this device's member key.
    ///
    /// `alias` is either the identity alias itself (on the device that
    /// created the identity) or this device's member alias that knows the
    /// group's KEL (on a device that joined it).
    ///
    /// Commitments this device cannot reveal — a desktop's reserve pool —
    /// are carried forward unchanged in both legs, so that pool stays
    /// valid. Returns the group's sequence number after leg 2.
    pub async fn add_group_member(
        &self,
        alias: String,
        group_aid: String,
        joiner_pubkey: String,
    ) -> Result<u64, KeriError> {
        let joiner: BasicPrefix = joiner_pubkey
            .parse()
            .map_err(|e| KeriError::Internal(format!("invalid joiner key: {e}")))?;
        let group: keri_core::prefix::IdentifierPrefix = group_aid
            .parse()
            .map_err(|e| KeriError::Internal(format!("invalid group AID: {e}")))?;

        let store = self.open_store()?;
        let mut id = store
            .load(&alias)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        let signer = self.get_signer(&alias).await?;
        let my_key = signer.basic_prefix(true);
        let acting_as_group = id.id() == &group;

        let state = id.find_state(&group).map_err(ctl("read group state"))?;
        require_threshold_one(&state)?;
        let current = state.current.public_keys.clone();
        let next = state.current.next_keys_data.next_keys_hashes();
        if key_position(&current, &joiner).is_some() {
            return Ok(state.sn);
        }
        let my_index = key_position(&current, &my_key).ok_or_else(|| {
            KeriError::Controller(format!(
                "{alias} signs with a key that is not one of {group}'s current keys"
            ))
        })?;

        let mut sn_expected = state.sn;
        // Resuming after leg 1: the joiner is committed already.
        let resuming = committed_position(&next, &joiner).is_some();
        let (state, next) = if resuming {
            (state, next)
        } else {
            // Leg 1: re-reveal the current keys (each committed by the
            // previous establishment event), commit current + joiner +
            // whatever else the previous event committed.
            let revealed: Vec<BasicPrefix> = current
                .iter()
                .map(|k| {
                    as_committed(&next, k).ok_or_else(|| {
                        KeriError::Controller(format!(
                            "current key {} is not committed as a next key; \
                             a removal must re-commit the members first",
                            k.to_str()
                        ))
                    })
                })
                .collect::<Result<_, _>>()?;
            let mut commits: Vec<SelfAddressingIdentifier> =
                revealed.iter().map(commitment_of).collect();
            commits.push(commitment_of(&joiner));
            commits.extend(
                next.iter()
                    .filter(|d| !revealed.iter().any(|k| d.verify_binding(k.to_str().as_bytes())))
                    .cloned(),
            );
            let prev_next = committed_position(&next, &my_key).unwrap_or(my_index) as u16;
            self.sign_group_rotation(
                &mut id,
                &signer,
                acting_as_group,
                &state,
                revealed,
                commits,
                my_index as u16,
                prev_next,
            )
            .await?;
            sn_expected += 1;
            // Leg 2 is built on the state leg 1 makes, which with witnesses
            // holds only once they have receipted it.
            self.publish_and_collect(&mut id, &signer, &group, sn_expected)
                .await?;
            let state = id.find_state(&group).map_err(ctl("read group state"))?;
            let next = state.current.next_keys_data.next_keys_hashes();
            (state, next)
        };

        // Leg 2: reveal current + joiner, commit the same members again
        // plus the carried-forward commitments.
        let mut revealed: Vec<BasicPrefix> = Vec::with_capacity(current.len() + 1);
        for k in current.iter().chain(std::iter::once(&joiner)) {
            revealed.push(as_committed(&next, k).ok_or_else(|| {
                KeriError::Controller(format!(
                    "{} is not committed as a next key; leg 1 did not land",
                    k.to_str()
                ))
            })?);
        }
        let mut commits: Vec<SelfAddressingIdentifier> =
            revealed.iter().map(commitment_of).collect();
        commits.extend(
            next.iter()
                .filter(|d| !revealed.iter().any(|k| d.verify_binding(k.to_str().as_bytes())))
                .cloned(),
        );
        let my_index = key_position(&revealed, &my_key).unwrap_or(my_index) as u16;
        let prev_next = committed_position(&next, &my_key).unwrap_or(my_index as usize) as u16;
        self.sign_group_rotation(
            &mut id,
            &signer,
            acting_as_group,
            &state,
            revealed,
            commits,
            my_index,
            prev_next,
        )
        .await?;
        sn_expected += 1;
        self.publish_and_collect(&mut id, &signer, &group, sn_expected)
            .await
    }
}

impl KeriMobileSdk {
    /// A device group's key, or a key a device group signs with, is not
    /// rotated by the single-key rotation: a group has no next key of its
    /// own, and rotating a member's device key alone deletes the key the
    /// group signs with. Membership changes go through a removal and an
    /// add instead.
    pub(crate) fn refuse_member_key_rotation(&self, alias: &str) -> Result<(), KeriError> {
        let state = self.load_key_state(alias)?;
        if state.current_label == state.next_label {
            return Err(KeriError::Controller(format!(
                "{alias} is a device group signing with a member key; it has no next key \
                 to rotate to"
            )));
        }
        for entry in std::fs::read_dir(&self.db_path)?.flatten() {
            let other = entry.file_name().to_string_lossy().into_owned();
            if other == alias {
                continue;
            }
            if let Ok(other_state) = self.load_key_state(&other) {
                if other_state.current_label == state.current_label {
                    return Err(KeriError::Controller(format!(
                        "{alias}'s key is the member key the device group {other} signs \
                         with; remove and re-add this device instead of rotating it"
                    )));
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn sign_group_rotation(
        &self,
        id: &mut keri_sdk::advanced::Identifier,
        signer: &KeriSigner,
        acting_as_group: bool,
        state: &IdentifierState,
        revealed: Vec<BasicPrefix>,
        commits: Vec<SelfAddressingIdentifier>,
        index: u16,
        prev_next_index: u16,
    ) -> Result<(), KeriError> {
        let event = keri_core::actor::event_generator::rotate_with_next_hashes(
            state.clone(),
            revealed,
            commits,
            1,
            1,
            vec![],
            vec![],
            witness_threshold(state),
            id.keri_version(),
        )
        .map_err(ctl("build group rotation"))?;
        let bytes = event.encode().map_err(ctl("encode group rotation"))?;
        let sig = sign(signer, &bytes)?;
        if acting_as_group {
            // The identity alias: its own KEL, with the index stated
            // explicitly — the controller would assume key 0.
            id.finalize_rotate_multi(
                &bytes,
                vec![IndexedSignature::new_both_diffrent(sig, index, prev_next_index)],
            )
            .await
            .map_err(ctl("save group rotation"))?;
        } else {
            // A member alias: the controller finds our index from our own
            // key, which is our member key.
            if index != prev_next_index {
                return Err(KeriError::Controller(format!(
                    "this device's key moves from position {prev_next_index} to {index}; \
                     a member alias can only sign it at one position"
                )));
            }
            id.finalize_group_event(&bytes, sig, vec![])
                .await
                .map_err(ctl("save group rotation"))?;
        }
        Ok(())
    }

    /// After the migration: `alias` signs with the member key from now on.
    /// The identity's own keys are no longer current or committed, so they
    /// are deleted.
    async fn adopt_member_key(
        &self,
        alias: &str,
        identity_state: &KeyState,
        member_state: &KeyState,
    ) -> Result<(), KeriError> {
        if identity_state.current_label == member_state.current_label {
            return Ok(());
        }
        self.save_key_state(
            alias,
            &KeyState {
                current_label: member_state.current_label.clone(),
                next_label: member_state.current_label.clone(),
                version: identity_state.version + 1,
            },
        )?;
        let factory = self.factory()?;
        for label in [&identity_state.current_label, &identity_state.next_label] {
            let _ = factory.delete(label).await;
        }
        Ok(())
    }
}

#[cfg(test)]
impl KeriMobileSdk {
    /// One identity-alias rotation revealing `revealed` and committing
    /// `commits`, signed by `signer` at its own position — lets tests stage
    /// a KEL mid-add or with a reserve commitment.
    pub(crate) async fn sign_group_rotation_for_tests(
        &self,
        id: &mut keri_sdk::advanced::Identifier,
        signer: &KeriSigner,
        state: &IdentifierState,
        revealed: Vec<BasicPrefix>,
        commits: Vec<SelfAddressingIdentifier>,
    ) -> Result<(), KeriError> {
        let me = signer.basic_prefix(true);
        let index = key_position(&revealed, &me).expect("signer is revealed") as u16;
        let prev = committed_position(&state.current.next_keys_data.next_keys_hashes(), &me)
            .expect("signer is committed") as u16;
        self.sign_group_rotation(id, signer, true, state, revealed, commits, index, prev)
            .await
    }
}
