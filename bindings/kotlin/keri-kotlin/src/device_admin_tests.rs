//! Adding devices, end to end on witness-less identities: an in-memory key
//! provider stands in for the Android Keystore.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use keri_core::prefix::{BasicPrefix, CesrPrimitive};
use keri_core::signer::Signer;

use crate::device_admin::{commitment_of, same_key};
use crate::error::KeyProviderError;
use crate::key_provider::{KeyProvider, PublicKey, SignatureAlgo};
use crate::types::{FfiDelegationConfig, FfiIdentifierConfig};
use crate::KeriMobileSdk;

#[derive(Default)]
struct MemoryKeys(Mutex<HashMap<String, Arc<Signer>>>);

#[async_trait::async_trait]
impl KeyProvider for MemoryKeys {
    async fn create_key(
        &self,
        label: String,
        _algorithm: SignatureAlgo,
    ) -> Result<PublicKey, KeyProviderError> {
        let signer = Arc::new(Signer::new());
        let bytes = signer.public_key().key();
        self.0.lock().unwrap().insert(label, signer);
        Ok(PublicKey { bytes, algorithm: SignatureAlgo::Ed25519 })
    }

    async fn open_key(&self, label: String) -> Result<PublicKey, KeyProviderError> {
        let keys = self.0.lock().unwrap();
        let signer = keys.get(&label).ok_or(KeyProviderError::NotFound(label))?;
        Ok(PublicKey { bytes: signer.public_key().key(), algorithm: SignatureAlgo::Ed25519 })
    }

    async fn sign(&self, label: String, message: Vec<u8>) -> Result<Vec<u8>, KeyProviderError> {
        let signer = self
            .0
            .lock()
            .unwrap()
            .get(&label)
            .cloned()
            .ok_or(KeyProviderError::NotFound(label))?;
        signer.sign(message).map_err(|e| KeyProviderError::Backend(e.to_string()))
    }

    async fn delete_key(&self, label: String) -> Result<(), KeyProviderError> {
        self.0.lock().unwrap().remove(&label);
        Ok(())
    }

    async fn list_keys(&self) -> Result<Vec<String>, KeyProviderError> {
        Ok(self.0.lock().unwrap().keys().cloned().collect())
    }
}

/// A device: its own SDK, key provider and database directory.
struct Device {
    sdk: Arc<KeriMobileSdk>,
    keys: Arc<MemoryKeys>,
    dir: PathBuf,
}

impl Drop for Device {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn device(name: &str) -> Device {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("test-devices")
        .join(format!(
            "{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
    std::fs::create_dir_all(&dir).unwrap();
    let sdk = KeriMobileSdk::new(dir.to_string_lossy().into_owned()).unwrap();
    let keys = Arc::new(MemoryKeys::default());
    sdk.register_key_provider(keys.clone()).unwrap();
    Device { sdk, keys, dir }
}

fn no_witnesses() -> FfiIdentifierConfig {
    FfiIdentifierConfig {
        witness_urls: vec![],
        witness_threshold: 0,
        watcher_urls: vec![],
        algorithm: SignatureAlgo::Ed25519,
    }
}

/// The current keys of `aid` as `alias`'s store knows them.
fn keys_of(d: &Device, alias: &str, aid: &str) -> Vec<BasicPrefix> {
    d.sdk
        .group_current_keys(alias.into(), aid.into())
        .unwrap()
        .iter()
        .map(|k| k.parse().unwrap())
        .collect()
}

fn next_commitments(d: &Device, alias: &str, aid: &str) -> Vec<said::SelfAddressingIdentifier> {
    let store = d.sdk.open_store().unwrap();
    let id = store.load(alias).unwrap();
    id.find_state(&aid.parse().unwrap())
        .unwrap()
        .current
        .next_keys_data
        .next_keys_hashes()
}

/// The key an alias's own KEL lists for it (a device's member key).
fn own_key(d: &Device, alias: &str) -> BasicPrefix {
    let aid = d.sdk.load_identifier(alias.into()).unwrap();
    keys_of(d, alias, &aid).remove(0)
}

/// A phone with an identity and a Device AID delegated by it.
async fn phone_with_device_aid() -> (Device, String, String) {
    let phone = device("phone");
    let identity = phone.sdk.create_identifier("id".into(), no_witnesses()).await.unwrap();
    let kel = String::from_utf8(
        phone.sdk.export_kel_cesr_for("id".into(), identity.clone()).unwrap(),
    )
    .unwrap();
    let request = phone
        .sdk
        .request_delegation_with_kel(
            "dev".into(),
            FfiDelegationConfig {
                delegator_aid: identity.clone(),
                witness_urls: vec![],
                witness_threshold: 0,
                algorithm: SignatureAlgo::Ed25519,
            },
            kel,
        )
        .await
        .unwrap();
    let seal = phone
        .sdk
        .approve_delegation("id".into(), request.dip_cesr.clone())
        .await
        .expect("approve the device's dip");
    phone.sdk.finalize_delegation("dev".into(), seal).await.unwrap();
    assert_eq!(
        phone.sdk.load_identifier("dev".into()).unwrap(),
        request.delegated_aid,
        "the device alias is promoted onto its delegated AID"
    );
    (phone, identity, request.delegated_aid)
}

#[tokio::test(flavor = "multi_thread")]
async fn approving_a_dip_completes_the_delegation() {
    let (phone, identity, device_aid) = phone_with_device_aid().await;
    // The identity's KEL holds the anchoring ixn: sn 1.
    let store = phone.sdk.open_store().unwrap();
    let id = store.load("id").unwrap();
    assert_eq!(id.find_state(&identity.parse().unwrap()).unwrap().sn, 1);
    assert!(!device_aid.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn migration_makes_a_one_of_two_group_signed_by_the_device_key() {
    let (phone, identity, _) = phone_with_device_aid().await;
    let member = own_key(&phone, "dev");
    let joiner = BasicPrefix::Ed25519(Signer::new().public_key());

    let returned = phone
        .sdk
        .migrate_single_to_group("id".into(), "dev".into(), joiner.to_str())
        .await
        .expect("migrate");
    assert!(same_key(&returned.parse().unwrap(), &member));

    let current = keys_of(&phone, "id", &identity);
    assert_eq!(current.len(), 2);
    assert!(same_key(&current[0], &member));
    assert!(same_key(&current[1], &joiner));

    // The identity alias now signs with the device's key.
    let signer = phone.sdk.get_signer("id").await.unwrap();
    assert!(same_key(&signer.basic_prefix(true), &member));
    // ...and its own two keys are gone.
    let labels = phone.keys.list_keys().await.unwrap();
    assert!(!labels.contains(&"id_v1".to_string()));
    assert!(!labels.contains(&"id_v2".to_string()));

    // Running it again changes nothing.
    phone
        .sdk
        .migrate_single_to_group("id".into(), "dev".into(), joiner.to_str())
        .await
        .expect("idempotent");
    assert_eq!(keys_of(&phone, "id", &identity).len(), 2);

    // The identity can still approve a delegation after it: the ixn is
    // signed at the device's position.
    let other = phone
        .sdk
        .request_delegation_with_kel(
            "dev2".into(),
            FfiDelegationConfig {
                delegator_aid: identity.clone(),
                witness_urls: vec![],
                witness_threshold: 0,
                algorithm: SignatureAlgo::Ed25519,
            },
            String::from_utf8(phone.sdk.export_kel_cesr_for("id".into(), identity.clone()).unwrap())
                .unwrap(),
        )
        .await
        .unwrap();
    let seal = phone
        .sdk
        .approve_delegation("id".into(), other.dip_cesr)
        .await
        .expect("approve after migration");
    phone.sdk.finalize_delegation("dev2".into(), seal).await.unwrap();
    assert_eq!(phone.sdk.load_identifier("dev2".into()).unwrap(), other.delegated_aid);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_identity_alias_adds_a_third_member() {
    let (phone, identity, _) = phone_with_device_aid().await;
    let joiner = BasicPrefix::Ed25519(Signer::new().public_key());
    phone
        .sdk
        .migrate_single_to_group("id".into(), "dev".into(), joiner.to_str())
        .await
        .unwrap();
    let third = BasicPrefix::Ed25519(Signer::new().public_key());
    let sn = phone
        .sdk
        .add_group_member("id".into(), identity.clone(), third.to_str())
        .await
        .expect("add a third member");
    assert_eq!(sn, 5, "icp, ixn, two migration legs, two add legs → sn 5");

    let current = keys_of(&phone, "id", &identity);
    assert_eq!(current.len(), 3);
    assert!(same_key(&current[2], &third));
    // Adding it again is a no-op.
    assert_eq!(
        phone
            .sdk
            .add_group_member("id".into(), identity.clone(), third.to_str())
            .await
            .unwrap(),
        sn
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_joined_member_adds_a_device_and_the_creator_verifies_it() {
    let (phone, identity, _) = phone_with_device_aid().await;

    // A second phone has its own key, which the first folds into the group.
    let second = device("second");
    second.sdk.create_identifier("member".into(), no_witnesses()).await.unwrap();
    let second_key = own_key(&second, "member");
    phone
        .sdk
        .migrate_single_to_group("id".into(), "dev".into(), second_key.to_str())
        .await
        .unwrap();

    // The second phone learns the group's KEL and adds a third device,
    // signing as a member.
    let group_kel = phone.sdk.export_kel_cesr_for("id".into(), identity.clone()).unwrap();
    second.sdk.import_kel("member".into(), group_kel).await.unwrap();
    let third = BasicPrefix::Ed25519(Signer::new().public_key());
    second
        .sdk
        .add_group_member("member".into(), identity.clone(), third.to_str())
        .await
        .expect("a member adds a device");
    assert_eq!(keys_of(&second, "member", &identity).len(), 3);

    // The creator accepts those events: they verify against the KEL.
    let updated = second.sdk.export_kel_cesr_for("member".into(), identity.clone()).unwrap();
    phone.sdk.import_kel("id".into(), updated).await.unwrap();
    let current = keys_of(&phone, "id", &identity);
    assert_eq!(current.len(), 3, "the creator applied the member's rotations");
    assert!(same_key(&current[2], &third));
}

#[tokio::test(flavor = "multi_thread")]
async fn commitments_this_device_cannot_reveal_are_carried_forward() {
    let (phone, identity, _) = phone_with_device_aid().await;
    let joiner = BasicPrefix::Ed25519(Signer::new().public_key());
    phone
        .sdk
        .migrate_single_to_group("id".into(), "dev".into(), joiner.to_str())
        .await
        .unwrap();

    // A desktop sibling's reserve slot: committed, never revealed here.
    let reserve = BasicPrefix::Ed25519NT(Signer::new().public_key());
    {
        let store = phone.sdk.open_store().unwrap();
        let mut id = store.load("id").unwrap();
        let state = id.find_state(&identity.parse().unwrap()).unwrap();
        let signer = phone.sdk.get_signer("id").await.unwrap();
        let mut commits: Vec<_> = state.current.public_keys.iter().map(commitment_of).collect();
        commits.push(commitment_of(&reserve));
        phone
            .sdk
            .sign_group_rotation_for_tests(
                &mut id,
                &signer,
                &state,
                state.current.public_keys.clone(),
                commits,
            )
            .await
            .unwrap();
    }

    let third = BasicPrefix::Ed25519(Signer::new().public_key());
    phone
        .sdk
        .add_group_member("id".into(), identity.clone(), third.to_str())
        .await
        .expect("add with a reserve commitment present");

    let next = next_commitments(&phone, "id", &identity);
    assert!(
        next.contains(&commitment_of(&reserve)),
        "the reserve commitment survives the add"
    );
    assert_eq!(next.len(), 4, "three members and the reserve");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_add_interrupted_after_leg_one_finishes_on_retry() {
    let (phone, identity, _) = phone_with_device_aid().await;
    let joiner = BasicPrefix::Ed25519(Signer::new().public_key());
    phone
        .sdk
        .migrate_single_to_group("id".into(), "dev".into(), joiner.to_str())
        .await
        .unwrap();

    // Leg 1 only: the third key is committed, not revealed.
    let third = BasicPrefix::Ed25519(Signer::new().public_key());
    {
        let store = phone.sdk.open_store().unwrap();
        let mut id = store.load("id").unwrap();
        let state = id.find_state(&identity.parse().unwrap()).unwrap();
        let signer = phone.sdk.get_signer("id").await.unwrap();
        let mut commits: Vec<_> = state.current.public_keys.iter().map(commitment_of).collect();
        commits.push(commitment_of(&third));
        phone
            .sdk
            .sign_group_rotation_for_tests(
                &mut id,
                &signer,
                &state,
                state.current.public_keys.clone(),
                commits,
            )
            .await
            .unwrap();
    }
    assert_eq!(keys_of(&phone, "id", &identity).len(), 2);

    phone
        .sdk
        .add_group_member("id".into(), identity.clone(), third.to_str())
        .await
        .expect("resume at leg 2");
    let current = keys_of(&phone, "id", &identity);
    assert_eq!(current.len(), 3);
    assert!(same_key(&current[2], &third));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_key_is_not_rotated_on_its_own() {
    let (phone, identity, _) = phone_with_device_aid().await;
    let joiner = BasicPrefix::Ed25519(Signer::new().public_key());
    phone
        .sdk
        .migrate_single_to_group("id".into(), "dev".into(), joiner.to_str())
        .await
        .unwrap();
    let rotation = || crate::types::FfiRotationConfig {
        witness_to_add: vec![],
        witness_to_remove: vec![],
        witness_threshold: None,
    };

    // The device key is the identity's member key: rotating it alone would
    // delete the key the identity signs with.
    let err = phone.sdk.rotate_keys("dev".into(), rotation()).await.unwrap_err();
    assert!(err.to_string().contains("member key"), "{err}");
    // The group itself has no next key of its own to rotate to.
    let err = phone.sdk.rotate_keys("id".into(), rotation()).await.unwrap_err();
    assert!(err.to_string().contains("device group"), "{err}");

    // Neither attempt touched anything.
    assert_eq!(keys_of(&phone, "id", &identity).len(), 2);
    let signer = phone.sdk.get_signer("id").await.unwrap();
    assert!(same_key(&signer.basic_prefix(true), &own_key(&phone, "dev")));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_joined_member_approves_a_new_device_for_the_group() {
    let (phone, identity, _) = phone_with_device_aid().await;
    let second = device("second");
    second.sdk.create_identifier("member".into(), no_witnesses()).await.unwrap();
    let second_key = own_key(&second, "member");
    phone
        .sdk
        .migrate_single_to_group("id".into(), "dev".into(), second_key.to_str())
        .await
        .unwrap();
    let group_kel = phone.sdk.export_kel_cesr_for("id".into(), identity.clone()).unwrap();
    second.sdk.import_kel("member".into(), group_kel).await.unwrap();

    // A third device asks the group to delegate its Device AID; the joined
    // member (not the creator) approves it.
    let third = device("third");
    let request = third
        .sdk
        .request_delegation_with_kel(
            "dev".into(),
            FfiDelegationConfig {
                delegator_aid: identity.clone(),
                witness_urls: vec![],
                witness_threshold: 0,
                algorithm: SignatureAlgo::Ed25519,
            },
            String::from_utf8(
                second.sdk.export_kel_cesr_for("member".into(), identity.clone()).unwrap(),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    let seal = second
        .sdk
        .approve_delegation("member".into(), request.dip_cesr)
        .await
        .expect("a member approves for the group");
    third.sdk.finalize_delegation("dev".into(), seal).await.expect("the seal verifies");
    assert_eq!(third.sdk.load_identifier("dev".into()).unwrap(), request.delegated_aid);

    // The creator accepts the member's ixn.
    let updated = second.sdk.export_kel_cesr_for("member".into(), identity.clone()).unwrap();
    phone.sdk.import_kel("id".into(), updated).await.unwrap();
    let store = phone.sdk.open_store().unwrap();
    let id = store.load("id").unwrap();
    assert_eq!(id.find_state(&identity.parse().unwrap()).unwrap().sn, 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_identity_without_a_watcher_has_no_end_role_to_hand_on() {
    let (phone, _, _) = phone_with_device_aid().await;
    assert_eq!(phone.sdk.export_watcher_endrole("id".into()).unwrap(), None);
}
