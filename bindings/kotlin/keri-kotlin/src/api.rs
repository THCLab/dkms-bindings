use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use serde::{Deserialize, Serialize};

use keri_core::prefix::CesrPrimitive;
use keri_keyprovider::{host::HostKeyProviderFactory, KeyProvider as KeriKp, KeyProviderFactory};

use crate::error::KeriError;
use crate::key_provider::{build_factory, KeyProvider, SignatureAlgo};
use crate::types::*;

/// Per-alias keystore-label bookkeeping. Lives next to the KeriStore DB
/// (in `<db_path>/<alias>/key_state.json`). Tracks the current/next key
/// labels so signing and rotation pick the correct host-side secret after
/// rotations have caused labels to diverge from the human-facing alias.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct KeyState {
    pub(crate) current_label: String,
    pub(crate) next_label: String,
    pub(crate) version: u32,
}

async fn resolve_location_scheme(url: &str) -> Result<keri_core::oobi::LocationScheme, KeriError> {
    let base = url::Url::parse(url).map_err(|e| KeriError::InvalidUrl {
        url: url.to_string(),
        reason: e.to_string(),
    })?;
    let introduce = base.join("introduce").map_err(|e| KeriError::InvalidUrl {
        url: url.to_string(),
        reason: format!("join: {e}"),
    })?;
    let resp = reqwest::get(introduce)
        .await
        .map_err(|e| KeriError::Network(format!("GET introduce: {e}")))?;
    resp.json::<keri_core::oobi::LocationScheme>()
        .await
        .map_err(|e| KeriError::Network(format!("invalid LocationScheme from '{url}': {e}")))
}

pub(crate) fn basic_prefix_for(
    algo: SignatureAlgo,
    pk_bytes: Vec<u8>,
    transferable: bool,
) -> keri_controller::BasicPrefix {
    let pk = keri_core::keys::PublicKey::new(pk_bytes);
    use keri_keyprovider::SignatureAlgorithm as A;
    match (algo.to_keri(), transferable) {
        (A::Ed25519, true) => keri_controller::BasicPrefix::Ed25519(pk),
        (A::Ed25519, false) => keri_controller::BasicPrefix::Ed25519NT(pk),
        (A::EcdsaSecp256k1, true) => keri_controller::BasicPrefix::ECDSAsecp256k1(pk),
        (A::EcdsaSecp256k1, false) => keri_controller::BasicPrefix::ECDSAsecp256k1NT(pk),
        (A::EcdsaSecp256r1, true) => keri_controller::BasicPrefix::ECDSA256r1(pk),
        (A::EcdsaSecp256r1, false) => keri_controller::BasicPrefix::ECDSA256r1NT(pk),
    }
}

fn signer_algorithm(a: SignatureAlgo) -> keri_core::signer::SignerAlgorithm {
    match a {
        SignatureAlgo::Ed25519 => keri_core::signer::SignerAlgorithm::Ed25519,
        SignatureAlgo::EcdsaSecp256k1 => keri_core::signer::SignerAlgorithm::EcdsaSecp256k1,
        SignatureAlgo::EcdsaSecp256r1 => keri_core::signer::SignerAlgorithm::EcdsaSecp256r1,
    }
}

/// Top-level mobile SDK object. One instance per app process.
#[derive(uniffi::Object)]
pub struct KeriMobileSdk {
    pub(crate) db_path: PathBuf,
    key_factory: OnceLock<Arc<HostKeyProviderFactory>>,
    store: Mutex<Option<Arc<keri_sdk::advanced::KeriStore>>>,
}

/// Point this crate's `log` records at logcat.
///
/// The `log` facade resolves its logger per shared object, so the
/// subscriber the host app installs in its own `.so` does not reach
/// these bindings — without this every log call here is dropped, and
/// a silent library is how a delegated alias could decline to promote
/// itself without anything saying so. Idempotent: `log` ignores a
/// second `init`, so repeated SDK construction is harmless.
fn init_logging() {
    #[cfg(target_os = "android")]
    {
        use std::sync::Once;
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            android_logger::init_once(
                android_logger::Config::default()
                    .with_max_level(log::LevelFilter::Debug)
                    .with_tag("keri-sdk"),
            );
        });
    }
}

/// How long `publish_delegation_to_witnesses` waits for the witnesses to
/// receipt a delegated inception: 20 × 1 s, as long as the desktop waits.
const DELEGATION_PULL_ATTEMPTS: u32 = 20;
const DELEGATION_PULL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

#[uniffi::export(async_runtime = "tokio")]
impl KeriMobileSdk {
    #[uniffi::constructor]
    pub fn new(db_path: String) -> Result<Arc<Self>, KeriError> {
        init_logging();
        Ok(Arc::new(Self {
            db_path: PathBuf::from(&db_path),
            key_factory: OnceLock::new(),
            store: Mutex::new(None),
        }))
    }

    /// Register the host-side key provider. Must be called before any
    /// identifier operation. Idempotent failure: second call returns an
    /// error rather than silently replacing the provider.
    pub fn register_key_provider(
        &self,
        provider: Arc<dyn KeyProvider>,
    ) -> Result<(), KeriError> {
        let factory = build_factory(provider);
        self.key_factory
            .set(Arc::new(factory))
            .map_err(|_| KeriError::Internal("key provider already registered".into()))
    }

    /// Drop the cached `KeriStore` (releasing the redb flock) and recursively
    /// delete `db_path`. The host's keystore is wiped separately.
    pub fn wipe(&self) -> Result<(), KeriError> {
        {
            let mut guard = self.store.lock().unwrap();
            *guard = None;
        }
        if self.db_path.exists() {
            std::fs::remove_dir_all(&self.db_path)?;
        }
        Ok(())
    }

    /// Delete a single identifier: recursively remove `<db_path>/<alias>`,
    /// which holds that alias's redb, key state, witness/watcher lists
    /// and all store mappings (`list_aliases` is purely directory-based,
    /// so this fully forgets the alias). The cached `KeriStore` is
    /// dropped first to release any redb flock. The host keystore keys
    /// (`<alias>_v1`/`_v2`) are left untouched — they are unreferenced
    /// once the KEL is gone and harmless.
    ///
    /// Used to roll back a half-minted delegated AID when a device-join
    /// fails after `request_delegation` but before completion, so a
    /// retry doesn't accumulate orphaned identifiers.
    pub fn delete_identifier(&self, alias: String) -> Result<(), KeriError> {
        {
            let mut guard = self.store.lock().unwrap();
            *guard = None;
        }
        let alias_dir = self.db_path.join(&alias);
        if alias_dir.exists() {
            std::fs::remove_dir_all(&alias_dir)?;
        }
        Ok(())
    }

    pub async fn create_identifier(
        &self,
        alias: String,
        config: FfiIdentifierConfig,
    ) -> Result<String, KeriError> {
        let factory = self.factory()?;
        let algo = config.algorithm;
        let current_label = format!("{alias}_v1");
        let next_label = format!("{alias}_v2");

        let current_provider = factory.create(&current_label, algo.to_keri()).await
            .map_err(|e| KeriError::KeyProvider(e.to_string()))?;
        let next_provider = factory.create(&next_label, algo.to_keri()).await
            .map_err(|e| KeriError::KeyProvider(e.to_string()))?;

        let next_pk =
            basic_prefix_for(algo, next_provider.public_key().bytes.clone(), false);

        let witnesses = futures::future::try_join_all(
            config.witness_urls.iter().map(|u| resolve_location_scheme(u)),
        )
        .await?;

        let watchers = futures::future::try_join_all(
            config.watcher_urls.iter().map(|u| resolve_location_scheme(u)),
        )
        .await?;

        // Stash the resolved LocationScheme JSON for `list_witnesses`
        // / OOBI assembly. The Identifier itself stores only the
        // BasicPrefix in its witness set; downstream consumers (e.g.
        // mesagkesto register) need the {eid, scheme, url} triple,
        // and re-resolving from the URLs each time is both slow and
        // network-flaky.
        self.save_witness_locations(&alias, &witnesses)?;
        // Same rationale for watchers — the UI needs the URL alongside
        // the EID, and only the resolution step has it.
        self.save_watcher_locations(&alias, &watchers)?;

        let sdk_config = keri_sdk::advanced::types::IdentifierConfig {
            witnesses,
            witness_threshold: config.witness_threshold,
            watchers,
            algorithm: signer_algorithm(algo),
        };

        let store = self.open_store()?;
        let (id, _signer) = store
            .create_with_provider(
                &alias,
                current_provider as Arc<dyn KeriKp>,
                next_pk,
                sdk_config,
            )
            .await
            .map_err(|e| KeriError::Controller(e.to_string()))?;

        store
            .save_id(&alias, id.id())
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        self.save_key_state(
            &alias,
            &KeyState {
                current_label,
                next_label,
                version: 1,
            },
        )?;

        Ok(id.id().to_str())
    }

    pub fn load_identifier(&self, alias: String) -> Result<String, KeriError> {
        let store = self.open_store()?;
        let id = store.load(&alias).map_err(|e| KeriError::Storage(e.to_string()))?;
        Ok(id.id().to_str())
    }

    pub fn list_aliases(&self) -> Result<Vec<String>, KeriError> {
        let store = self.open_store()?;
        store.list_aliases().map_err(|e| KeriError::Storage(e.to_string()))
    }

    pub async fn sign(
        &self,
        alias: String,
        data: Vec<u8>,
    ) -> Result<FfiSignedEnvelope, KeriError> {
        let store = self.open_store()?;
        let id = store.load(&alias).map_err(|e| KeriError::Storage(e.to_string()))?;
        let signer = self.get_signer(&alias).await?;

        let result = keri_sdk::advanced::signing::sign(&id, &signer, &data)
            .map_err(|e| KeriError::Controller(e.to_string()))?;
        Ok(FfiSignedEnvelope {
            payload: result.payload,
            cesr: result.cesr,
        })
    }

    pub fn verify(
        &self,
        alias: String,
        cesr: Vec<u8>,
    ) -> Result<FfiVerifiedPayload, KeriError> {
        let store = self.open_store()?;
        let id = store.load(&alias).map_err(|e| KeriError::Storage(e.to_string()))?;
        let result = keri_sdk::advanced::signing::verify(&id, &cesr)
            .map_err(|e| KeriError::Controller(e.to_string()))?;
        Ok(FfiVerifiedPayload {
            payload: result.payload,
            signer_id: result.signer_id.to_str(),
        })
    }

    /// Verify a **raw** detached-CESR stream (`<payload><CESR signatures>`,
    /// the payload signed verbatim — no `{"p":…}` envelope) against the local
    /// KELs reachable through `alias`'s store. This is the format
    /// `sign_to_cesr` produces and the one cyfron-core / mesagkesto use
    /// (`KeriController::verify_cesr_for_aid` → `verify_from_cesr`); the
    /// `{"p":…}`-wrapping [`Self::verify`] cannot read it (it fails with
    /// "missing 'p' field in payload"). Returns `Ok(())` iff the embedded
    /// signer's signature verifies against its known KEL.
    pub fn verify_from_cesr(&self, alias: String, cesr: Vec<u8>) -> Result<(), KeriError> {
        let store = self.open_store()?;
        let id = store.load(&alias).map_err(|e| KeriError::Storage(e.to_string()))?;
        id.verify_from_cesr(&cesr)
            .map_err(|e| KeriError::Controller(e.to_string()))
    }

    pub async fn rotate_keys(
        &self,
        alias: String,
        config: FfiRotationConfig,
    ) -> Result<(), KeriError> {
        self.refuse_member_key_rotation(&alias)?;
        let factory = self.factory()?;
        let store = self.open_store()?;
        let mut id = store.load(&alias).map_err(|e| KeriError::Storage(e.to_string()))?;
        let mut state = self.load_key_state(&alias)?;

        let new_current_provider = factory
            .open(&state.next_label)
            .await
            .map_err(|e| KeriError::KeyProvider(e.to_string()))?;
        let algo = SignatureAlgo::from_keri(new_current_provider.public_key().algorithm);
        let signer = keri_sdk::advanced::keyprovider_adapter::KeriSigner::from(
            new_current_provider as Arc<dyn KeriKp>,
        );

        let new_next_label = format!("{alias}_v{}", state.version + 2);
        let new_next_provider = factory
            .create(&new_next_label, algo.to_keri())
            .await
            .map_err(|e| KeriError::KeyProvider(e.to_string()))?;
        let new_next_pk =
            basic_prefix_for(algo, new_next_provider.public_key().bytes.clone(), false);

        let witness_to_add = futures::future::try_join_all(
            config
                .witness_to_add
                .iter()
                .map(|u| resolve_location_scheme(u)),
        )
        .await?;

        let witness_to_remove: Vec<keri_controller::BasicPrefix> = config
            .witness_to_remove
            .iter()
            .filter_map(|w| w.parse().ok())
            .collect();

        let rot_config = keri_sdk::advanced::types::RotationConfig {
            new_next_pk,
            // Single provider-held next key — its pre-rotation threshold is 1.
            new_next_threshold: 1,
            witness_to_add,
            witness_to_remove,
            witness_threshold: config.witness_threshold,
        };

        keri_sdk::advanced::operations::rotate(&mut id, signer, rot_config.clone())
            .await
            .map_err(|e| KeriError::Controller(e.to_string()))?;

        // Keep witnesses.json aligned with the new witness set so
        // `list_witnesses` (and any OOBI assembly that hangs off it)
        // reflects the rotation. Drop entries whose eid is in
        // witness_to_remove, then append the resolved add list.
        let removed_eids: std::collections::HashSet<String> = rot_config
            .witness_to_remove
            .iter()
            .map(|p| p.to_str())
            .collect();
        let mut kept: Vec<serde_json::Value> = self
            .load_witness_locations(&alias)?
            .into_iter()
            .filter(|v| {
                v.get("eid")
                    .and_then(|e| e.as_str())
                    .map(|eid| !removed_eids.contains(eid))
                    .unwrap_or(true)
            })
            .collect();
        for ws in &rot_config.witness_to_add {
            if let Ok(v) = serde_json::to_value(ws) {
                if !kept.iter().any(|existing| existing == &v) {
                    kept.push(v);
                }
            }
        }
        self.save_witness_locations_json(&alias, &kept)?;

        let previous_current =
            std::mem::replace(&mut state.current_label, state.next_label.clone());
        state.next_label = new_next_label;
        state.version += 1;
        self.save_key_state(&alias, &state)?;

        let _ = factory.delete(&previous_current).await;
        Ok(())
    }

    /// Produce a KEL rotation event on a multi-sig group AID this
    /// alias is a signing member of. Same primitive cyfron-core uses
    /// to remove a device from the group (drop its key from
    /// `new_participants`).
    ///
    /// For a 1-of-N group the acting member's signature alone is
    /// sufficient and the rotation completes in this call. For k-of-N
    /// the other members must co-sign: the returned forwards carry the
    /// rotation to them, and the app delivers each to its `to` (e.g.
    /// through mesagkesto); the recipient passes it to
    /// [`Self::receive_forwards`].
    pub async fn rotate_group(
        &self,
        alias: String,
        group_aid: String,
        config: FfiGroupRotationConfig,
    ) -> Result<Vec<FfiForward>, KeriError> {
        let store = self.open_store()?;
        let mut id = store
            .load(&alias)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        let signer = self.get_signer(&alias).await?;

        let group_id: keri_controller::IdentifierPrefix = group_aid
            .parse()
            .map_err(|e| KeriError::Internal(format!("invalid group AID: {e}")))?;

        let new_participants: Vec<keri_controller::IdentifierPrefix> = config
            .new_participants
            .iter()
            .map(|s| s.parse())
            .collect::<std::result::Result<_, _>>()
            .map_err(|e| KeriError::Internal(format!("invalid participant AID: {e}")))?;

        let witness_to_add = futures::future::try_join_all(
            config
                .witness_to_add
                .iter()
                .map(|u| resolve_location_scheme(u)),
        )
        .await?;

        let witness_to_remove: Vec<keri_controller::BasicPrefix> = config
            .witness_to_remove
            .iter()
            .filter_map(|w| w.parse().ok())
            .collect();

        let rot_config = keri_sdk::advanced::types::GroupRotationConfig {
            new_participants,
            new_signature_threshold: config.new_signature_threshold,
            new_next_threshold: config.new_next_threshold,
            witness_to_add,
            witness_to_remove,
            witness_threshold: config.witness_threshold,
        };

        let forwards =
            keri_sdk::advanced::operations::rotate_group(&mut id, &signer, &group_id, rot_config)
                .await
                .map_err(|e| KeriError::Controller(e.to_string()))?;
        Ok(forwards.into_iter().map(ffi_forward).collect())
    }

    /// The current signing keys of `group_aid` (CESR) as `alias`'s store
    /// knows them — the set a partial-reveal rotation diffs against.
    pub fn group_current_keys(
        &self,
        alias: String,
        group_aid: String,
    ) -> Result<Vec<String>, KeriError> {
        let store = self.open_store()?;
        let id = store
            .load(&alias)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        let group: keri_controller::IdentifierPrefix = group_aid
            .parse()
            .map_err(|e| KeriError::Internal(format!("invalid group AID: {e}")))?;
        let state = id
            .find_state(&group)
            .map_err(|e| KeriError::Controller(e.to_string()))?;
        Ok(state
            .current
            .public_keys
            .iter()
            .map(|k| k.to_str())
            .collect())
    }

    /// Partial-reveal rotation of a group this alias is a current member of.
    ///
    /// `revealed_keys_cesr` become the group's current keys — each must
    /// have been pre-committed in the prior next-key set — and
    /// `next_keys_cesr` its next-key set, at next threshold 1, signed by
    /// this alias's key alone (peer-equal 1-of-N groups). This is how a
    /// device drops a sibling's slot key: the group's members are bare
    /// slot keys with no KEL of their own, so [`Self::rotate_group`],
    /// which resolves each participant by its KEL, cannot remove one — it
    /// keeps the pre-committed set intact and returns Ok.
    ///
    /// Publishes the event to the group's witnesses and collects their
    /// receipts. Returns the group's new sequence number; an error when
    /// the event did not land (the caller leaves the removal pending).
    pub async fn rotate_reveal_group_members(
        &self,
        alias: String,
        group_aid: String,
        revealed_keys_cesr: Vec<String>,
        next_keys_cesr: Vec<String>,
    ) -> Result<u64, KeriError> {
        use keri_core::event::sections::threshold::SignatureThreshold;
        use keri_core::prefix::{BasicPrefix, SelfSigningPrefix};

        let store = self.open_store()?;
        let mut id = store
            .load(&alias)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        let signer = self.get_signer(&alias).await?;
        let group: keri_controller::IdentifierPrefix = group_aid
            .parse()
            .map_err(|e| KeriError::Internal(format!("invalid group AID: {e}")))?;
        let state = id
            .find_state(&group)
            .map_err(|e| KeriError::Controller(e.to_string()))?;
        let parse_keys = |keys: &[String], what: &str| -> Result<Vec<BasicPrefix>, KeriError> {
            keys.iter()
                .map(|k| {
                    k.parse::<BasicPrefix>()
                        .map_err(|e| KeriError::Internal(format!("invalid {what} key {k}: {e}")))
                })
                .collect()
        };
        let current = parse_keys(&revealed_keys_cesr, "revealed")?;
        if current.is_empty() {
            return Err(KeriError::Internal(
                "a rotation must reveal at least one key".into(),
            ));
        }
        let next = parse_keys(&next_keys_cesr, "next")?;
        let witness_threshold = match state.witness_config.tally {
            SignatureThreshold::Simple(n) => n,
            _ => state.witness_config.witnesses.len() as u64,
        };
        let sn_before = state.sn;
        let rot = keri_core::actor::event_generator::rotate(
            state,
            current,
            next,
            1,
            vec![],
            vec![],
            witness_threshold,
            id.keri_version(),
        )
        .map_err(|e| KeriError::Controller(format!("build group rotation: {e}")))?
        .into_bytes();
        let sig = SelfSigningPrefix::new(
            signer.signing_code(),
            signer
                .sign(&rot)
                .map_err(|e| KeriError::Controller(format!("sign group rotation: {e}")))?,
        )
        .map_err(|e| KeriError::Controller(format!("sign group rotation: {e}")))?;
        // Signed by this alias alone, with no exchanges for co-signers, so
        // there is nothing to forward.
        id.finalize_group_event(&rot, sig, vec![])
            .await
            .map_err(|e| KeriError::Controller(format!("finalize group rotation: {e}")))?;
        id.notify_witnesses()
            .await
            .map_err(|e| KeriError::Controller(format!("notify witnesses: {e}")))?;
        // Collect the group's receipts so the accepted key state advances.
        let witnesses = id
            .find_state(&group)
            .map(|s| s.witness_config.witnesses)
            .unwrap_or_default();
        for witness in &witnesses {
            keri_sdk::advanced::operations::collect_receipts(&mut id, &signer, &group, witness)
                .await
                .map_err(|e| {
                    KeriError::Controller(format!(
                        "group rotation: collect receipts from {}: {e}",
                        witness.to_str()
                    ))
                })?;
        }
        let sn_after = id
            .find_state(&group)
            .map_err(|e| KeriError::Controller(e.to_string()))?
            .sn;
        if sn_after <= sn_before {
            return Err(KeriError::Controller(format!(
                "the group rotation was published but its witnesses have not receipted it \
                 (sn still {sn_before}); retry once they are reachable"
            )));
        }
        Ok(sn_after)
    }

    /// Issue a credential: an ACDC 2.0 of the schema with SAID `schema`,
    /// carrying `attributes_json` (a JSON object; an `"i"` field makes it
    /// targeted at that holder AID), in a private registry of its own. The
    /// registry inception and the issuance are anchored in `alias`'s KEL
    /// and the witnesses' receipts collected.
    ///
    /// Returns the presentation to hand to the holder and the registry's
    /// blinding salt. The bindings do not keep the blinding: store it
    /// securely, it is needed to revoke the credential.
    pub async fn issue_credential(
        &self,
        alias: String,
        schema: String,
        attributes_json: String,
    ) -> Result<FfiIssuedCredential, KeriError> {
        let attributes = parse_attributes(&attributes_json)?;
        let store = self.open_store()?;
        let mut id = store.load(&alias).map_err(|e| KeriError::Storage(e.to_string()))?;
        let signer = self.get_signer(&alias).await?;
        let issuer = id.id().to_str();
        let salt = keri_sdk::advanced::Salt::random();
        let blinding = keri_sdk::advanced::Blinding::Private(salt.clone());

        let presentation = keri_sdk::advanced::registry::issue(
            &mut id,
            signer,
            &blinding,
            |registry| {
                keri_sdk::acdc::Acdc::builder(&issuer, &schema)
                    .private()
                    .registry(registry.to_string())
                    .attributes(attributes)
                    .build(keri_sdk::acdc::Kind::Json, keri_sdk::acdc::HashFunctionCode::Blake3_256)
            },
        )
        .await
        .map_err(|e| KeriError::Controller(e.to_string()))?;

        let acdc = &presentation.acdc;
        Ok(FfiIssuedCredential {
            said: acdc.said().to_string(),
            registry: acdc.registry().unwrap_or_default().to_string(),
            acdc: acdc_text(acdc)?,
            presentation: encode_presentation(&presentation)?,
            blinding: salt.to_qb64(),
        })
    }

    /// Revoke a credential `alias` issued. `presentation` is the
    /// credential as [`Self::issue_credential`] returned it (or any later
    /// presentation of it) and `blinding` the salt returned with it.
    ///
    /// Returns the presentation in the revoked state. Verifiers learn of
    /// the revocation only when it is presented to them, so deliver it to
    /// the holder.
    pub async fn revoke_credential(
        &self,
        alias: String,
        presentation: Vec<u8>,
        blinding: String,
    ) -> Result<Vec<u8>, KeriError> {
        let acdc = parse_presentation(&presentation)?.acdc;
        let salt = keri_sdk::advanced::Salt::from_qb64(&blinding)
            .map_err(|e| KeriError::Internal(format!("invalid blinding: {e}")))?;
        let store = self.open_store()?;
        let mut id = store.load(&alias).map_err(|e| KeriError::Storage(e.to_string()))?;
        let signer = self.get_signer(&alias).await?;
        let revoked = keri_sdk::advanced::registry::revoke(
            &mut id,
            signer,
            &keri_sdk::advanced::Blinding::Private(salt),
            acdc,
        )
        .await
        .map_err(|e| KeriError::Controller(e.to_string()))?;
        encode_presentation(&revoked)
    }

    /// Ingest a delegator's KEL CESR stream into `alias`'s local
    /// store. The mobile join-by-QR flow calls this with the primary
    /// device's KEL bytes carried inside the invite payload, so the
    /// delegator's seal can be validated locally without a witness
    /// or watcher round-trip.
    ///
    /// Idempotent — calling twice with the same stream is a no-op.
    pub async fn import_delegator_kel(
        &self,
        alias: String,
        kel_cesr: String,
    ) -> Result<(), KeriError> {
        use keri_core::actor::parse_notice_stream;
        let store = self.open_store()?;
        let id = store
            .load(&alias)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        let notices = parse_notice_stream(kel_cesr.as_bytes())
            .map_err(|e| KeriError::Internal(format!("parse delegator KEL: {e}")))?;
        for notice in &notices {
            id.save_notice(notice)
                .map_err(|e| KeriError::Controller(e.to_string()))?;
        }
        Ok(())
    }

    /// Ingest a peer's KEL CESR stream into `alias`'s local store and
    /// **process** it into verifiable key state — so a later
    /// `verify_from_cesr` for that peer resolves its key state locally without
    /// a watcher/witness round-trip.
    ///
    /// Goes through the redb `KnownEvents::process_stream`, exactly as the
    /// desktop does (`cyfron_core::keri::KeriController::import_kel_tofu`): both
    /// clients ingest a self-certifying bundle's KEL the same way. This is
    /// distinct from [`Self::import_delegator_kel`], which only `save`s the
    /// notices (persist, no processing) for the delegation-seal flow and so
    /// does not establish the verifiable state signature checks need.
    /// Trust-on-first-use; idempotent on already-known events.
    pub async fn import_kel(&self, alias: String, kel_cesr: Vec<u8>) -> Result<(), KeriError> {
        let store = self.open_store()?;
        let id = store
            .load(&alias)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        let known = id
            .inner()
            .ok_or_else(|| {
                KeriError::Internal("import_kel requires the redb storage backend".into())
            })?
            .known_events
            .clone();
        known
            .process_stream(&kel_cesr)
            .map_err(|e| KeriError::Controller(format!("import_kel: process_stream failed: {e}")))?;
        Ok(())
    }

    /// Build a delegated-AID inception event ('dip') under `alias`
    /// delegated by `config.delegator_aid`, and persist the alias →
    /// delegated_prefix and alias → delegator mappings. Returns the delegated
    /// AID and the dip CESR ready for out-of-band transport to the delegator.
    ///
    /// After the delegator returns the signed delegating `ixn`, call
    /// [`Self::finalize_delegation`] to attach the seal to the local KEL. When
    /// the delegator's KEL is already in hand (the QR invite carries it),
    /// prefer [`Self::request_delegation_with_kel`] to ingest it in one call.
    pub async fn request_delegation(
        &self,
        alias: String,
        config: FfiDelegationConfig,
    ) -> Result<FfiDelegationRequest, KeriError> {
        self.mint_delegation(&alias, config, "").await
    }

    /// Atomic version of `request_delegation` + `import_delegator_kel`: mint
    /// the delegated AID and ingest the delegator's KEL in a single call,
    /// through one live controller. Use this in QR-pairing flows where
    /// splitting the two across separate FFI calls would reopen `<alias>/db`
    /// and race on redb's in-process lock registry.
    pub async fn request_delegation_with_kel(
        &self,
        alias: String,
        config: FfiDelegationConfig,
        delegator_kel_cesr: String,
    ) -> Result<FfiDelegationRequest, KeriError> {
        self.mint_delegation(&alias, config, &delegator_kel_cesr).await
    }

    /// Apply the delegator's signed `ixn` (CESR) to `alias`'s
    /// previously-escrowed `dip`, completing the delegated AID's
    /// KEL. The delegator's own KEL must already be present in the
    /// local store (call `import_delegator_kel` first).
    pub async fn finalize_delegation(
        &self,
        alias: String,
        delegator_seal_cesr: String,
    ) -> Result<(), KeriError> {
        let store = self.open_store()?;
        let id = store
            .load(&alias)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        keri_sdk::advanced::operations::finalize_delegation_with_seal(&id, &delegator_seal_cesr)
            .await
            .map_err(|e| KeriError::Controller(e.to_string()))?;
        // The `dip` has now cleared escrow, so the delegated AID is fully
        // operational — promote the alias to operate under it. `mint_delegation`
        // persists a throwaway precursor inception as the alias's `id`; until
        // this swap, `load_identifier`/signing run under the precursor, so the
        // device's leaf attestations (and everything else it signs) are bound to
        // an AID no peer can tie to the device, and verification against the
        // delegated AID fails. Reuse the live `store`/`id` handles to avoid
        // reopening `<alias>/db` (redb in-process lock). Best-effort/idempotent.
        self.promote_delegated_alias(&store, &id, &alias)?;
        Ok(())
    }

    /// Publish a freshly-finalised delegated AID's `dip` to its
    /// witnesses so a remote watcher can later fetch the KEL.
    ///
    /// The out-of-band pairing flow (`request_delegation` +
    /// `finalize_delegation`) builds and completes the `dip` purely in
    /// the local store — it never notifies witnesses. As a result a
    /// third party resolving the delegated AID through a watcher gets
    /// `KELNotFound`. Call this after [`finalize_delegation`] (the
    /// delegator's anchoring `ixn` must already be on the shared
    /// witnesses, which the primary publishes when it approves) to push
    /// the device `dip` and pull back the witness receipts. Mirrors the
    /// desktop daemon's `publish_delegation_to_witnesses` device leg.
    ///
    /// Requires witnesses to be configured on the delegated AID (mint
    /// it with a non-empty `witness_urls`) and the delegator's KEL to
    /// be present locally (`request_delegation_with_kel` /
    /// `import_delegator_kel`).
    pub async fn publish_delegation_to_witnesses(
        &self,
        alias: String,
        delegator_aid: String,
    ) -> Result<(), KeriError> {
        let delegator: keri_controller::IdentifierPrefix = delegator_aid
            .parse()
            .map_err(|e| KeriError::Internal(format!("invalid delegator AID: {e}")))?;
        let store = self.open_store()?;
        let mut id = store
            .load(&alias)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        let signer = self.get_signer(&alias).await?;
        // The receipts to collect are for this device's *delegated*
        // identifier, not for the alias's current one.
        // Until the promotion below runs, `id.id()` is still the
        // throwaway precursor `mint_delegation` created — asking about
        // that fetches the precursor's own receipts and never the one
        // the delegated inception is waiting for, so the inception
        // stays escrowed and the promotion can never happen. Prefer the
        // delegated prefix recorded at mint time.
        let delegated_prefix = store
            .load_delegated_prefix(&alias)
            .unwrap_or_else(|_| id.id().clone());
        if id.get_kel(&delegator).is_none() {
            return Err(KeriError::Controller(format!(
                "the delegator {delegator} KEL is not known locally; import it first"
            )));
        }
        let witnesses = id.witnesses();
        if witnesses.is_empty() {
            return Err(KeriError::Controller(format!(
                "{} has no witnesses configured",
                id.id()
            )));
        }
        id.notify_witnesses()
            .await
            .map_err(|e| KeriError::Controller(e.to_string()))?;
        // A delegated inception waits in escrow until it is receipted, and an
        // escrowed event is not in the queue `notify_witnesses` sends: send
        // the dip itself. Its digest is the delegated AID.
        if let keri_controller::IdentifierPrefix::SelfAddressing(said) = &delegated_prefix {
            match id.publish_approved_delegated_event(&said.said).await {
                Ok(true) => {}
                Ok(false) => log::warn!(
                    "publish_delegation_to_witnesses: no approval known for {delegated_prefix}"
                ),
                Err(e) => {
                    return Err(KeriError::Controller(format!(
                        "send {delegated_prefix}'s inception to its witnesses: {e}"
                    )));
                }
            }
        }
        // The delegator's approval already arrived out of band
        // (`finalize_delegation`); what is left is the witnesses' receipts.
        // Witnesses receipt with latency, and a delegated inception is
        // accepted only with the delegator's anchoring event receipted too,
        // so ask for the delegator's KEL first and then the dip's, until the
        // dip is accepted (as the desktop's `complete_device_delegation`).
        for attempt in 0..DELEGATION_PULL_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(DELEGATION_PULL_INTERVAL).await;
            }
            for witness in &witnesses {
                for about in [&delegator, &delegated_prefix] {
                    if let Err(e) = keri_sdk::advanced::operations::collect_receipts(
                        &mut id, &signer, about, witness,
                    )
                    .await
                    {
                        log::debug!(
                            "publish_delegation_to_witnesses: {} about {about}: {e}",
                            witness.to_str()
                        );
                    }
                }
            }
            if id.find_state(&delegated_prefix).is_ok() {
                break;
            }
        }
        // Promote the alias to operate under its delegated AID (same swap as
        // finalize_delegation) — or say why not: a device left on its
        // precursor signs as an AID its identity does not list.
        self.promote_delegated_alias(&store, &id, &alias)?;
        // Promotion happens exactly when the dip is accepted.
        if id.find_state(&delegated_prefix).is_err() {
            return Err(KeriError::Controller(format!(
                "the witnesses have not receipted {alias}'s delegated inception \
                 {delegated_prefix} yet; retry once they answer"
            )));
        }
        Ok(())
    }

    /// LocationScheme JSON strings for the witnesses `alias` was
    /// configured against, in creation order. Each entry is a JSON
    /// object with `{eid, scheme, url}` — the exact shape OOBI
    /// challenge assembly (mesagkesto register/authenticate)
    /// expects. Returns an empty list when the alias was created
    /// without witnesses or pre-dates this persistence pass.
    pub fn list_witnesses(&self, alias: String) -> Result<Vec<String>, KeriError> {
        Ok(self
            .load_witness_locations(&alias)?
            .iter()
            .map(|v| v.to_string())
            .collect())
    }

    /// AID prefixes of the watchers currently authorised for `alias`.
    /// Same semantics as `cyfron_core::keri::KeriController::list_watchers`
    /// so callers comparing across desktop / mobile get the same set.
    pub fn list_watchers(&self, alias: String) -> Result<Vec<String>, KeriError> {
        let store = self.open_store()?;
        let id = store
            .load(&alias)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        let watchers = id
            .watchers()
            .map_err(|e| KeriError::Controller(e.to_string()))?;
        Ok(watchers.into_iter().map(|p| p.to_str()).collect())
    }

    /// Whether `alias` has at least one authorised watcher. Used as a
    /// precondition before processing inbound traffic — without a
    /// watcher the controller has no path to fetch and verify remote
    /// KELs. Pure derivation of [`Self::list_watchers`]; surfaced as a
    /// dedicated method so callers don't pay the Vec allocation just to
    /// check non-emptiness.
    pub fn has_watcher(&self, alias: String) -> Result<bool, KeriError> {
        Ok(!self.list_watchers(alias)?.is_empty())
    }

    /// `alias`'s signed watcher end-role reply(ies) as a CESR stream, or
    /// `None` when it has authorized no watcher.
    ///
    /// A device that joins this identity as a member cannot sign a watcher
    /// authorization for the group itself, and without one it cannot open
    /// the identity's mailbox; the approver hands it this one (the desktop's
    /// `export_watcher_endrole_cesr`).
    pub fn export_watcher_endrole(&self, alias: String) -> Result<Option<String>, KeriError> {
        use keri_core::event_message::signed_event_message::{Message, Op};
        use keri_core::oobi::Role;
        let store = self.open_store()?;
        let id = store
            .load(&alias)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        let replies = id
            .inner()
            .ok_or_else(|| {
                KeriError::Internal("export_watcher_endrole requires the redb storage backend".into())
            })?
            .known_events
            .oobi_manager
            .get_end_role(id.id(), Role::Watcher)
            .map_err(|e| KeriError::Storage(e.to_string()))?
            .unwrap_or_default();
        let mut out = Vec::new();
        for r in replies {
            if let Ok(bytes) = Message::Op(Op::Reply(r)).to_cesr() {
                out.extend_from_slice(&bytes);
            }
        }
        Ok((!out.is_empty()).then(|| String::from_utf8_lossy(&out).into_owned()))
    }

    /// LocationScheme JSON strings for the watchers `alias` was
    /// configured against. Mirrors `list_witnesses` so the UI can show
    /// the watcher URL next to the EID without re-resolving the OOBI.
    /// Returns an empty list for aliases that pre-date watcher
    /// persistence or had no watchers at creation.
    pub fn list_watcher_locations(
        &self,
        alias: String,
    ) -> Result<Vec<String>, KeriError> {
        Ok(self
            .load_watcher_locations(&alias)?
            .iter()
            .map(|v| v.to_string())
            .collect())
    }

    /// Authorise an additional watcher for an existing `alias`. The
    /// `watcher_url` is resolved to its `LocationScheme`, the role
    /// reply is signed with the alias's current signer, and the
    /// LocationScheme is appended to the persisted list so
    /// `list_watcher_locations` reflects it on the next call.
    ///
    /// Mirrors `cyfron_core::keri::KeriController::add_watcher`.
    pub async fn add_watcher(
        &self,
        alias: String,
        watcher_url: String,
    ) -> Result<(), KeriError> {
        let location = resolve_location_scheme(&watcher_url).await?;
        let store = self.open_store()?;
        let mut id = store
            .load(&alias)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        let signer = self.get_signer(&alias).await?;
        keri_sdk::advanced::operations::add_watcher(&mut id, &signer, &location)
            .await
            .map_err(|e| KeriError::Controller(e.to_string()))?;

        let mut existing = self.load_watcher_locations(&alias)?;
        let new_val = serde_json::to_value(&location)
            .map_err(|e| KeriError::Internal(e.to_string()))?;
        if !existing.iter().any(|v| v == &new_val) {
            existing.push(new_val);
            self.save_watcher_locations_json(&alias, &existing)?;
        }
        Ok(())
    }

    /// Remove a watcher from the persisted list for `alias`. Matches
    /// the entry by `eid` (LocationScheme.eid field) and rewrites
    /// `watchers.json` without it.
    ///
    /// Config-layer remove only: KERI's `end_role_add` is not cleanly
    /// revocable from the controller side without a key rotation, so
    /// the watcher's prior authorisation reply remains in the store.
    /// In practice this is enough — the device stops querying the
    /// watcher and `list_watcher_locations` no longer surfaces it, so
    /// new OOBI assembly skips it. Mirrors the desktop daemon's
    /// `delete_watcher_handler` semantics.
    pub fn remove_watcher(
        &self,
        alias: String,
        watcher_eid: String,
    ) -> Result<(), KeriError> {
        let existing = self.load_watcher_locations(&alias)?;
        let filtered: Vec<serde_json::Value> = existing
            .into_iter()
            .filter(|v| {
                v.get("eid").and_then(|e| e.as_str()) != Some(watcher_eid.as_str())
            })
            .collect();
        self.save_watcher_locations_json(&alias, &filtered)
    }

    /// Head (sn, SAID) of the locally-stored KEL for `aid`, looked up
    /// through `via_alias`'s redb. `None` when no KEL is stored yet
    /// (e.g. the AID was never resolved by this alias's watcher).
    ///
    /// Mirrors `cyfron_core::keri::KeriController::kel_head`.
    pub fn kel_head(
        &self,
        via_alias: String,
        aid: String,
    ) -> Result<Option<FfiKelHead>, KeriError> {
        use keri_core::prefix::IdentifierPrefix;
        use std::str::FromStr;
        let store = self.open_store()?;
        let id = store
            .load(&via_alias)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        let target = IdentifierPrefix::from_str(&aid).map_err(|e| {
            KeriError::Controller(format!("invalid aid {aid}: {e}"))
        })?;
        match id.find_state(&target) {
            Ok(s) => Ok(Some(FfiKelHead {
                sn: s.sn,
                said: s.last_event_digest.said.to_str(),
            })),
            Err(_) => Ok(None),
        }
    }

    /// Pull `target_aid`'s full KEL via every watcher authorised for
    /// `via_alias`. Returns `Ok(())` only after at least one watcher
    /// has responded AND the resulting state was persisted locally —
    /// matches `cyfron_core::keri::KeriController::query_kel_for`'s
    /// "no false-positive sync" guarantee so the UI's "KEL synced"
    /// toast on desktop and mobile mean the same thing.
    pub async fn query_kel_for(
        &self,
        via_alias: String,
        target_aid: String,
    ) -> Result<(), KeriError> {
        use keri_controller::SelfSigningPrefix;
        use keri_core::prefix::IdentifierPrefix;
        use keri_sdk::advanced::operations::SigningBackend;
        use std::str::FromStr;

        let store = self.open_store()?;
        let id = store
            .load(&via_alias)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        let signer = self.get_signer(&via_alias).await?;
        let target = IdentifierPrefix::from_str(&target_aid).map_err(|e| {
            KeriError::Controller(format!("invalid target aid {target_aid}: {e}"))
        })?;

        let watchers = id
            .watchers()
            .map_err(|e| KeriError::Controller(e.to_string()))?;
        if watchers.is_empty() {
            return Err(KeriError::Controller(format!(
                "alias {via_alias} has no watcher configured; cannot fetch KEL for {target_aid}"
            )));
        }

        let mut queries = Vec::with_capacity(watchers.len());
        for watcher in watchers {
            let qry = id.query_full_log(&target, watcher).map_err(|e| {
                KeriError::Controller(format!("query_full_log failed: {e}"))
            })?;
            let encoded = qry
                .encode()
                .map_err(|e| KeriError::Controller(e.to_string()))?;
            let sig_bytes = signer
                .sign_data(&encoded)
                .map_err(|e| KeriError::Controller(format!("sign_data: {e}")))?;
            // Label the signature with the signer's OWN algorithm. Hard-coding
            // Ed25519 here made every watcher query from a P-256 identifier
            // (which is what an Android hardware-backed alias is — see
            // `SignatureAlgo::EcdsaSecp256r1`) unverifiable: the watcher reads
            // ECDSA256r1 from our KEL, reads Ed25519Sha512 off the signature,
            // and keriox's `verify()` rejects the pair as
            // `WrongSignatureTypeError` without ever checking the bytes. Every
            // peer lookup failed identically, so such a device could never
            // hydrate a single peer KEL.
            let sig = SelfSigningPrefix::new(signer.signing_code(), sig_bytes)
                .map_err(|e| KeriError::Controller(format!("signature: {e}")))?;
            queries.push((qry, sig));
        }

        let total = queries.len();
        let (_resp, errs) = id.finalize_query(queries).await;
        if errs.len() >= total {
            return Err(KeriError::Controller(format!(
                "no watcher returned a KEL for {target_aid}: {errs:?}"
            )));
        }
        if id.get_kel(&target).is_none() {
            return Err(KeriError::Controller(format!(
                "watcher accepted but no KEL stored for {target_aid}"
            )));
        }
        Ok(())
    }

    /// Record an OOBI in `via_alias`'s local controller so the
    /// controller knows where to find the referenced peer's
    /// witnesses. This is the first half of the cyfron-style
    /// peer-onboarding pair — call [`Self::send_oobi_to_watcher`]
    /// next so a configured watcher can actually fetch the peer's
    /// KEL on demand. Either step alone is insufficient: location
    /// info without watcher delegation leaves the watcher unable
    /// to authenticate later `query_kel_for` calls.
    ///
    /// `oobi_json` accepts either of two shapes:
    ///
    ///   * `{"eid": "...", "scheme": "https", "url": "..."}` — a
    ///     LocationScheme, used for both witness OOBIs and watcher
    ///     OOBIs.
    ///   * `{"cid": "...", "eid": "...", "role": "witness"|"watcher"}` —
    ///     an EndRole binding, used to associate an AID with its
    ///     authorised end-role agent.
    ///
    /// Mirrors `cyfron_core::keri::KeriController::resolve_oobi_any`.
    pub async fn resolve_oobi(
        &self,
        via_alias: String,
        oobi_json: String,
    ) -> Result<(), KeriError> {
        use keri_controller::{EndRole, LocationScheme, Oobi};
        let oobi = parse_oobi_json(&oobi_json)?;
        let store = self.open_store()?;
        let id = store
            .load(&via_alias)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        id.resolve_oobi(&oobi)
            .await
            .map_err(|e| KeriError::Controller(e.to_string()))?;
        // Silence unused-import warnings: the parse helper covers
        // both shapes; we still want the explicit `use` for readers
        // who jump straight to this function.
        let _: Option<LocationScheme> = None;
        let _: Option<EndRole> = None;
        let _: Option<Oobi> = None;
        Ok(())
    }

    /// Push an OOBI to `via_alias`'s authorised watcher so the
    /// watcher can fetch / verify the referenced KEL on demand.
    /// [`Self::resolve_oobi`] alone only records location info in
    /// the local controller — without this step the watcher has no
    /// way to reach the peer's witnesses, and a subsequent
    /// [`Self::query_kel_for`] returns `InvalidSignature` from the
    /// watcher actor (it can't validate a KEL it never fetched).
    ///
    /// `oobi_json` accepts the same two shapes as
    /// [`Self::resolve_oobi`]. Mirrors
    /// `cyfron_core::keri::KeriController::send_oobi_to_watcher`.
    pub async fn send_oobi_to_watcher(
        &self,
        via_alias: String,
        oobi_json: String,
    ) -> Result<(), KeriError> {
        let oobi = parse_oobi_json(&oobi_json)?;
        let store = self.open_store()?;
        let id = store
            .load(&via_alias)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        let our_id = id.id().clone();
        id.send_oobi_to_watcher(&our_id, &oobi)
            .await
            .map_err(|e| KeriError::Controller(e.to_string()))?;
        Ok(())
    }

    /// Sign `json` and return the wire form mesagkesto expects:
    /// `<JSON_payload><CESR_signatures>` concatenated. Unlike
    /// [`Self::sign`], the payload is NOT wrapped in a `{"p":"…"}`
    /// envelope — the bytes the caller passed in are the payload
    /// half of the output.
    ///
    /// Mirrors `cyfron_core::keri::KeriController::sign_raw_cesr`
    /// byte-for-byte so server-side challenge/response verification
    /// handles desktop and mobile the same way.
    pub async fn sign_to_cesr(
        &self,
        alias: String,
        json: String,
    ) -> Result<String, KeriError> {
        let store = self.open_store()?;
        let id = store
            .load(&alias)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        let signer = self.get_signer(&alias).await?;
        keri_sdk::advanced::signing::sign_to_cesr(&id, &signer, &json)
            .map_err(|e| KeriError::Controller(e.to_string()))
    }

    /// Sign `json` on behalf of `group_aid`, a multi-sig identifier
    /// whose current key set includes this alias's key.
    ///
    /// [`Self::sign_to_cesr`] attributes the signature to the alias's
    /// own identifier, which is what a device does when it speaks for
    /// itself. Speaking for the identity it is a member of needs the
    /// signature attributed to that identity instead — a broker
    /// verifying a challenge resolves the identity's key state and
    /// rejects anything signed as somebody else, even by a key the
    /// identity authorises.
    ///
    /// Fails if this alias's key is not among the group's current
    /// keys, or if the group's key state is not known locally.
    pub async fn sign_to_cesr_as_group(
        &self,
        alias: String,
        group_aid: String,
        json: String,
    ) -> Result<String, KeriError> {
        let group: keri_controller::IdentifierPrefix = group_aid
            .parse()
            .map_err(|e| KeriError::Internal(format!("invalid group AID: {e}")))?;
        let store = self.open_store()?;
        let id = store
            .load(&alias)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        let signer = self.get_signer(&alias).await?;
        keri_sdk::advanced::signing::sign_as_group_to_cesr(&id, &signer, &group, &json)
            .map_err(|e| KeriError::Controller(e.to_string()))
    }

    /// Export the locally-stored KEL for `aid` as CESR bytes, looked up
    /// through `via_alias`'s redb. Returns the same byte stream that
    /// `KnownEvents::find_kel` produces — the wire form callers like
    /// `cyfron_core::keri::summarize_kel_for_cesr` parse into a
    /// human-readable summary.
    ///
    /// `via_alias` is the alias whose store is consulted first. When
    /// the target AID is the alias's own AID (or any AID a watcher
    /// query has previously resolved into it) the bytes come back
    /// immediately. For multi-sig group AIDs, the typical caller is the
    /// *member* alias that participates in the group — the group's KEL
    /// is fetched into the member's redb via prior watcher queries.
    ///
    /// Errors with a `PersistenceError` when no KEL is stored locally
    /// for `aid` under `via_alias`. Callers that want to fall back
    /// across every alias should iterate themselves; this method
    /// intentionally does not, so the caller controls which alias's
    /// signature trail it is reading.
    pub fn export_kel_cesr_for(
        &self,
        via_alias: String,
        aid: String,
    ) -> Result<Vec<u8>, KeriError> {
        use keri_core::prefix::IdentifierPrefix;
        use std::str::FromStr;
        let store = self.open_store()?;
        let id = store
            .load(&via_alias)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        let target = IdentifierPrefix::from_str(&aid).map_err(|e| {
            KeriError::Controller(format!("invalid aid {aid}: {e}"))
        })?;
        id.get_kel_cesr(&target)
            .ok_or_else(|| {
                KeriError::Storage(format!("no KEL stored for {aid} under alias {via_alias}"))
            })?
            .map(|cesr| cesr.into_bytes())
            .map_err(|e| KeriError::Controller(e.to_string()))
    }

    pub fn show_kel(&self, alias: String) -> Result<String, KeriError> {
        let store = self.open_store()?;
        let id = store.load(&alias).map_err(|e| KeriError::Storage(e.to_string()))?;

        let aid = id.id().to_str();
        let state_present = id.find_state(id.id()).is_ok();
        let notices = id.get_kel(id.id()).unwrap_or_default();
        let kel_text = notices
            .iter()
            .map(|n| format!("{n:?}"))
            .collect::<Vec<_>>()
            .join("\n---\n");
        let key_state_repr = std::fs::read_to_string(self.key_state_path(&alias))
            .unwrap_or_else(|e| format!("<error reading key_state.json: {e}>"));
        Ok(format!(
            "alias: {alias}\n\
             AID: {aid}\n\
             state present: {state_present}\n\
             events: {}\n\
             key_state.json:\n{key_state_repr}\n\
             ---KEL---\n{kel_text}",
            notices.len(),
        ))
    }

    // ───────────────────────────────────────────────────────────────────────
    // High-level facade
    //
    // These delegate to the keriox-sdk `Keri` facade so Android callers get the
    // same "list my identities / verify against anyone / import by URL or KEL /
    // judge a presented credential" ergonomics as the Rust facade.
    //
    // The facade is built with `Keri::from_store`, which wraps the *same*
    // cached `KeriStore` this SDK already holds and shares its controller cache
    // — so the facade and this binding's `advanced::*` calls run side by side
    // without the redb file-lock collision a second `Keri::open` would cause.
    //
    // Facade capabilities still implemented over `advanced::*` (the mobile /
    // cyfron-specific surface the facade does not cover), and the remaining SDK
    // gaps, are tracked in `FACADE_PARITY.md` next to this crate.
    // ───────────────────────────────────────────────────────────────────────

    /// Aliases of the identities this store controls — own identities only.
    /// Imported contacts (kept under `.contacts/…`) and other bookkeeping
    /// aliases are excluded. Delegates to `keri_sdk::Keri::identities`; use
    /// [`Self::list_aliases`] for the unfiltered set.
    pub fn list_identities(&self) -> Result<Vec<String>, KeriError> {
        Ok(self.facade()?.identities()?)
    }

    /// Verify a signed CESR message against *every* identity and contact this
    /// store knows, returning the payload and the proven signer — the caller
    /// need not know who signed it up front. Delegates to
    /// `keri_sdk::Keri::verify`: purely local, no network calls. Fails when the
    /// signer's key history is not known locally (import it first with
    /// [`Self::import_contact`]) or when the signature does not match. Use
    /// [`Self::verify`] when the signing alias is already known.
    pub fn verify_any(&self, cesr: Vec<u8>) -> Result<FfiVerifiedPayload, KeriError> {
        let cesr = std::str::from_utf8(&cesr)
            .map_err(|e| KeriError::Internal(format!("CESR is not UTF-8 text: {e}")))?;
        let verified = self.facade()?.verify(cesr)?;
        Ok(FfiVerifiedPayload {
            payload: verified.payload,
            signer_id: verified.signer.to_string(),
        })
    }

    /// Import another party's identity so their signatures can be verified
    /// ([`Self::verify_any`]). Delegates to `keri_sdk::Keri::import_contact`,
    /// which accepts what the other side shared:
    ///   * their **OOBI URL** (`…/oobi/<id>[/witness/<eid>]`) — the key
    ///     history is fetched from the witness in the URL, or
    ///   * their **key history** itself (the CESR string a peer exports) —
    ///     fully offline; the same bytes the mobile QR-pairing flow carries.
    ///
    /// The contact is stored under `.contacts/<id>`. Importing again later
    /// picks up any key rotations they made. Returns the imported id.
    pub async fn import_contact(&self, source: String) -> Result<String, KeriError> {
        Ok(self.facade()?.import_contact(&source).await?.to_string())
    }

    /// Judge a presented credential (a presentation from
    /// [`Self::issue_credential`] / [`Self::revoke_credential`], as the
    /// holder shows it) against its issuer's key history as known to any
    /// identity or contact of this store. Delegates to
    /// `keri_sdk::Keri::verify_credential`: purely local, no network. The
    /// state is the state presented — there is no network status check.
    ///
    /// `Indeterminate` usually means the issuer's KEL is not known here or
    /// is stale: import or refresh it ([`Self::import_contact`],
    /// [`Self::query_kel_for`]) and retry.
    pub fn verify_credential(
        &self,
        presentation: Vec<u8>,
    ) -> Result<FfiCredentialStatus, KeriError> {
        let status = self.facade()?.verify_credential(&presentation)?;
        Ok(map_facade_status(status))
    }

    /// Take a message delivered to `alias` (a forward another party
    /// produced, such as a group event to co-sign or a delegation
    /// request, carried by the app through mesagkesto or any channel) and
    /// return the requests that need this identifier's decision. The
    /// senders' KELs must be known locally.
    pub async fn receive_forwards(
        &self,
        alias: String,
        message: Vec<u8>,
    ) -> Result<Vec<FfiPendingRequest>, KeriError> {
        use keri_controller::ActionRequired;
        let store = self.open_store()?;
        let mut id = store
            .load(&alias)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        let requests = keri_sdk::advanced::operations::receive_forwards(&mut id, &message)
            .await
            .map_err(|e| KeriError::Controller(e.to_string()))?;
        requests
            .into_iter()
            .map(|request| {
                let (kind, identifier) = match &request {
                    keri_sdk::advanced::PendingRequest::Delegation(r) => {
                        (FfiPendingRequestKind::Delegation, r.identifier())
                    }
                    keri_sdk::advanced::PendingRequest::Multisig(r) => {
                        (FfiPendingRequestKind::Multisig, r.group_prefix())
                    }
                };
                let (event, exchange) = match request.into_action_required() {
                    ActionRequired::DelegationRequest(ev, exn)
                    | ActionRequired::MultisigRequest(ev, exn) => (
                        ev.encode().map_err(|e| KeriError::Internal(e.to_string()))?,
                        exn.encode().map_err(|e| KeriError::Internal(e.to_string()))?,
                    ),
                };
                Ok(FfiPendingRequest {
                    kind,
                    identifier: identifier.to_str(),
                    event: String::from_utf8_lossy(&event).into_owned(),
                    exchange: String::from_utf8_lossy(&exchange).into_owned(),
                })
            })
            .collect()
    }
}

impl KeriMobileSdk {
    /// Build the high-level `keri_sdk::Keri` facade around this SDK's cached
    /// `KeriStore`. `Keri::from_store` shares the store's controller cache, so
    /// the facade and the binding's `advanced::*` calls coexist without
    /// opening the redb databases a second time (which would deadlock on
    /// redb's exclusive file lock). Cheap to call per-operation — it only
    /// clones the store `Arc` and wraps it.
    fn facade(&self) -> Result<keri_sdk::Keri, KeriError> {
        Ok(keri_sdk::Keri::from_store(self.open_store()?))
    }

    /// Shared body of [`Self::request_delegation`] and
    /// [`Self::request_delegation_with_kel`].
    ///
    /// Mints a delegated-AID inception (`dip`) under `alias` delegated by
    /// `config.delegator_aid`, optionally ingesting the delegator's KEL
    /// (`delegator_kel_cesr`, empty to skip) through the same live identifier,
    /// then persists the alias → id / delegator / delegated-prefix mappings and
    /// the key state. Returns the delegated AID and the `dip` CESR for
    /// out-of-band transport to the delegator.
    ///
    /// Everything runs through the store's single cached controller for
    /// `alias` (`controller_for`): redb allows one open `Database` per file per
    /// process, so the mint, the optional KEL ingest, and later
    /// `load`/`finalize`/`sign` must all share one controller rather than
    /// opening a second over `<alias>/db`.
    async fn mint_delegation(
        &self,
        alias: &str,
        config: FfiDelegationConfig,
        delegator_kel_cesr: &str,
    ) -> Result<FfiDelegationRequest, KeriError> {
        let factory = self.factory()?;
        let algo = config.algorithm;
        let current_label = format!("{alias}_v1");
        let next_label = format!("{alias}_v2");

        let current_provider = factory
            .create(&current_label, algo.to_keri())
            .await
            .map_err(|e| KeriError::KeyProvider(e.to_string()))?;
        let next_provider = factory
            .create(&next_label, algo.to_keri())
            .await
            .map_err(|e| KeriError::KeyProvider(e.to_string()))?;
        let next_pk = basic_prefix_for(algo, next_provider.public_key().bytes.clone(), false);

        let witnesses = futures::future::try_join_all(
            config.witness_urls.iter().map(|u| resolve_location_scheme(u)),
        )
        .await?;
        // Persist the resolved {eid, scheme, url} triples so `list_witnesses` /
        // OOBI assembly can recover them (as `create_identifier` does).
        // Without this a delegated AID minted with witnesses reports an empty
        // witness set, its OOBI comes back empty, and register / remote watcher
        // KEL lookups both fail.
        self.save_witness_locations(alias, &witnesses)?;

        let delegator: keri_controller::IdentifierPrefix = config
            .delegator_aid
            .parse()
            .map_err(|e| KeriError::Internal(format!("invalid delegator AID: {e}")))?;
        let delegation_config = keri_sdk::advanced::types::DelegationConfig {
            delegator: delegator.clone(),
            witnesses,
            witness_threshold: config.witness_threshold,
            watchers: vec![],
            algorithm: signer_algorithm(algo),
        };

        std::fs::create_dir_all(self.db_path.join(alias))?;
        let store = self.open_store()?;
        let controller = store
            .controller_for(alias)
            .map_err(|e| KeriError::Controller(e.to_string()))?;

        let signer: Arc<dyn KeriKp> = current_provider.clone();
        let (temp_id, delegated_prefix, dip_cesr) =
            keri_sdk::advanced::operations::build_delegation_request_with_controller(
                &controller,
                signer,
                next_pk,
                delegation_config,
            )
            .await
            .map_err(|e| KeriError::Controller(e.to_string()))?;

        // Ingest the delegator's KEL (if supplied) through the same live
        // identifier so its seal can be validated locally without a witness
        // round-trip — the QR invite carries these bytes inline.
        if !delegator_kel_cesr.is_empty() {
            use keri_core::actor::parse_notice_stream;
            let notices = parse_notice_stream(delegator_kel_cesr.as_bytes())
                .map_err(|e| KeriError::Internal(format!("parse delegator KEL: {e}")))?;
            for notice in &notices {
                temp_id
                    .save_notice(notice)
                    .map_err(|e| KeriError::Controller(e.to_string()))?;
            }
        }

        store
            .save_id(alias, temp_id.id())
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        store
            .save_delegator(alias, &delegator)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        // `temp_id.id()` is the throwaway precursor used to bootstrap the
        // delegated inception; persist the *delegated* prefix too, or the alias
        // resolves only to the precursor and the joiner operates on the wrong
        // AID — it can then neither publish nor serve its own delegated KEL (the
        // desktop sees `KELNotFound` for the device). Mirrors the desktop's
        // `build_delegation_request_oob`.
        store
            .save_delegated_prefix(alias, &delegated_prefix)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        self.save_key_state(
            alias,
            &KeyState {
                current_label,
                next_label,
                version: 1,
            },
        )?;

        Ok(FfiDelegationRequest {
            delegated_aid: delegated_prefix.to_str(),
            dip_cesr,
        })
    }

    pub(crate) fn factory(&self) -> Result<Arc<HostKeyProviderFactory>, KeriError> {
        self.key_factory
            .get()
            .cloned()
            .ok_or(KeriError::KeyProviderUnregistered)
    }

    /// Promote a delegated alias so it operates **under its delegated AID**
    /// once the `dip` is out of escrow. [`Self::mint_delegation`] persists a
    /// throwaway precursor inception as the alias's signing `id` and the
    /// delegated prefix only as side metadata (`save_delegated_prefix`); until
    /// this swap, `load_identifier`/signing run under the precursor, so the
    /// device's leaf attestations are bound to an AID no peer can tie to it and
    /// verification against the delegated AID fails. Swaps `id` to the delegated
    /// prefix so the device signs as its real (delegated) AID.
    ///
    /// Reuses caller-provided live `store`/`id` handles so it never reopens
    /// `<alias>/db` (redb in-process lock). Idempotent and best-effort: a no-op
    /// if the alias is not delegated, is already promoted, or the `dip` has not
    /// yet cleared escrow.
    /// Every exit here is `Ok(())`, including the ones that decline to
    /// promote: the caller cannot distinguish "promoted" from "left on
    /// the precursor", and callers above it report success either way.
    /// A device that silently stays on its precursor AID is one the
    /// group does not list, so its shared-identity mailbox refuses it
    /// and it syncs nothing — with every log line up the stack saying
    /// the delegation was finalised. Say which branch was taken.
    fn promote_delegated_alias(
        &self,
        store: &keri_sdk::advanced::KeriStore,
        id: &keri_sdk::advanced::Identifier,
        alias: &str,
    ) -> Result<(), KeriError> {
        let Ok(delegated_prefix) = store.load_delegated_prefix(alias) else {
            log::warn!(
                "promote_delegated_alias: alias '{alias}' has no delegated prefix recorded —                  not a delegated alias, leaving it as is"
            );
            return Ok(());
        };
        if *id.id() == delegated_prefix {
            log::debug!("promote_delegated_alias: alias '{alias}' already runs as {delegated_prefix}");
            return Ok(());
        }
        if let Err(e) = id.find_state(&delegated_prefix) {
            // Which half is missing? The dip stays escrowed until the
            // delegator's anchoring event is both present *and*
            // accepted here, so report what this store knows about the
            // delegator — "we never took their KEL" and "we have their
            // KEL and the escrow still will not release" are different
            // bugs with the same symptom.
            let delegator_state = match store.load_delegator(alias) {
                Ok(delegator) => match id.find_state(&delegator) {
                    Ok(st) => format!("delegator {delegator} accepted locally at sn {}", st.sn),
                    Err(de) => format!("delegator {delegator} NOT accepted locally ({de})"),
                },
                Err(de) => format!("no delegator recorded for this alias ({de})"),
            };
            log::warn!(
                "promote_delegated_alias: alias '{alias}' stays on precursor {} - its delegated \
                 inception {delegated_prefix} is not accepted locally yet ({e}); {delegator_state}. \
                 The device will sign as an AID its group does not list.",
                id.id()
            );
            return Ok(());
        }
        store
            .save_id(alias, &delegated_prefix)
            .map_err(|e| KeriError::Storage(e.to_string()))?;
        log::info!("promote_delegated_alias: alias '{alias}' promoted to {delegated_prefix}");
        Ok(())
    }

    pub(crate) fn open_store(&self) -> Result<Arc<keri_sdk::advanced::KeriStore>, KeriError> {
        let mut guard = self.store.lock().unwrap();
        if let Some(s) = guard.as_ref() {
            return Ok(s.clone());
        }
        let s = Arc::new(
            keri_sdk::advanced::KeriStore::open(self.db_path.clone())
                .map_err(|e| KeriError::Storage(e.to_string()))?,
        );
        *guard = Some(s.clone());
        Ok(s)
    }

    fn key_state_path(&self, alias: &str) -> PathBuf {
        self.db_path.join(alias).join("key_state.json")
    }

    fn witnesses_path(&self, alias: &str) -> PathBuf {
        self.db_path.join(alias).join("witnesses.json")
    }

    fn watchers_path(&self, alias: &str) -> PathBuf {
        self.db_path.join(alias).join("watchers.json")
    }

    fn save_witness_locations(
        &self,
        alias: &str,
        witnesses: &[keri_core::oobi::LocationScheme],
    ) -> Result<(), KeriError> {
        let json_values: Vec<serde_json::Value> = witnesses
            .iter()
            .map(|w| serde_json::to_value(w).unwrap_or(serde_json::Value::Null))
            .filter(|v| !v.is_null())
            .collect();
        self.save_witness_locations_json(alias, &json_values)
    }

    fn save_witness_locations_json(
        &self,
        alias: &str,
        values: &[serde_json::Value],
    ) -> Result<(), KeriError> {
        let path = self.witnesses_path(alias);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, serde_json::to_vec_pretty(values)?)?;
        Ok(())
    }

    fn load_witness_locations(
        &self,
        alias: &str,
    ) -> Result<Vec<serde_json::Value>, KeriError> {
        let path = self.witnesses_path(alias);
        match std::fs::read(&path) {
            Ok(bytes) if !bytes.is_empty() => Ok(serde_json::from_slice(&bytes)?),
            _ => Ok(Vec::new()),
        }
    }

    fn save_watcher_locations(
        &self,
        alias: &str,
        watchers: &[keri_core::oobi::LocationScheme],
    ) -> Result<(), KeriError> {
        let json_values: Vec<serde_json::Value> = watchers
            .iter()
            .map(|w| serde_json::to_value(w).unwrap_or(serde_json::Value::Null))
            .filter(|v| !v.is_null())
            .collect();
        self.save_watcher_locations_json(alias, &json_values)
    }

    fn save_watcher_locations_json(
        &self,
        alias: &str,
        values: &[serde_json::Value],
    ) -> Result<(), KeriError> {
        let path = self.watchers_path(alias);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, serde_json::to_vec_pretty(values)?)?;
        Ok(())
    }

    fn load_watcher_locations(
        &self,
        alias: &str,
    ) -> Result<Vec<serde_json::Value>, KeriError> {
        let path = self.watchers_path(alias);
        match std::fs::read(&path) {
            Ok(bytes) if !bytes.is_empty() => Ok(serde_json::from_slice(&bytes)?),
            _ => Ok(Vec::new()),
        }
    }

    pub(crate) fn save_key_state(&self, alias: &str, state: &KeyState) -> Result<(), KeriError> {
        let path = self.key_state_path(alias);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, serde_json::to_vec_pretty(state)?)?;
        Ok(())
    }

    pub(crate) fn load_key_state(&self, alias: &str) -> Result<KeyState, KeriError> {
        let bytes = std::fs::read(self.key_state_path(alias))?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub(crate) async fn get_signer(
        &self,
        alias: &str,
    ) -> Result<keri_sdk::advanced::keyprovider_adapter::KeriSigner, KeriError> {
        let factory = self.factory()?;
        let label = self
            .load_key_state(alias)
            .map(|s| s.current_label)
            .unwrap_or_else(|_| alias.to_string());
        let provider = factory
            .open(&label)
            .await
            .map_err(|e| KeriError::KeyProvider(e.to_string()))?;
        Ok(keri_sdk::advanced::keyprovider_adapter::KeriSigner::from(
            provider as Arc<dyn KeriKp>,
        ))
    }
}

/// Parse an OOBI from JSON. Accepts either a LocationScheme
/// (`{eid, scheme, url}`) or an EndRole (`{cid, eid, role}`).
/// The shape is auto-detected by which keys are present so callers
/// can hand us either canonical OOBI form without having to know
/// the type up front. Mirrors the parsing inside
/// `cyfron-serviced::handlers::contacts::bootstrap_peer_verification`.
fn parse_oobi_json(s: &str) -> Result<keri_controller::Oobi, KeriError> {
    use keri_controller::{EndRole, LocationScheme, Oobi};
    let value: serde_json::Value = serde_json::from_str(s)
        .map_err(|e| KeriError::Controller(format!("oobi_json not JSON: {e}")))?;
    if value.get("cid").is_some() && value.get("role").is_some() {
        let er: EndRole = serde_json::from_value(value)
            .map_err(|e| KeriError::Controller(format!("oobi_json not EndRole: {e}")))?;
        Ok(Oobi::EndRole(er))
    } else if value.get("url").is_some() {
        let ls: LocationScheme = serde_json::from_value(value)
            .map_err(|e| KeriError::Controller(format!("oobi_json not LocationScheme: {e}")))?;
        Ok(Oobi::Location(ls))
    } else {
        Err(KeriError::Controller(format!(
            "oobi_json missing both 'url' (LocationScheme) and 'cid+role' (EndRole): {s}"
        )))
    }
}

/// Map the high-level facade's credential status onto the FFI enum.
fn map_facade_status(s: keri_sdk::CredentialStatus) -> FfiCredentialStatus {
    match s {
        keri_sdk::CredentialStatus::Issued => FfiCredentialStatus::Valid,
        keri_sdk::CredentialStatus::Revoked => FfiCredentialStatus::Revoked,
        keri_sdk::CredentialStatus::Indeterminate(reason) => {
            FfiCredentialStatus::Indeterminate { reason }
        }
        keri_sdk::CredentialStatus::Rejected(reason) => FfiCredentialStatus::Rejected { reason },
    }
}

fn ffi_forward(forward: keri_sdk::advanced::Forward) -> FfiForward {
    FfiForward {
        to: forward.to.to_str(),
        message: forward.message,
    }
}

/// Credential attributes from a JSON object, keeping its field order (part
/// of the SAID). Reserved labels (`i`, `dt`, …) go where ACDC puts them.
fn parse_attributes(json: &str) -> Result<keri_sdk::acdc::Block, KeriError> {
    let value: keri_sdk::acdc::Value = serde_json::from_str(json)
        .map_err(|e| KeriError::Internal(format!("attributes are not JSON: {e}")))?;
    let keri_sdk::acdc::Value::Object(fields) = value else {
        return Err(KeriError::Internal("attributes must be a JSON object".into()));
    };
    Ok(fields
        .into_iter()
        .fold(keri_sdk::acdc::Block::new(), |block, (label, value)| block.with(label, value)))
}

fn parse_presentation(bytes: &[u8]) -> Result<keri_sdk::advanced::Presentation, KeriError> {
    keri_sdk::advanced::Presentation::parse(bytes)
        .map_err(|e| KeriError::Internal(format!("invalid presentation: {e}")))
}

fn encode_presentation(p: &keri_sdk::advanced::Presentation) -> Result<Vec<u8>, KeriError> {
    p.to_cesr()
        .map_err(|e| KeriError::Internal(format!("encode presentation: {e}")))
}

fn acdc_text(acdc: &keri_sdk::acdc::Acdc) -> Result<String, KeriError> {
    String::from_utf8(acdc.raw().to_vec())
        .map_err(|e| KeriError::Internal(format!("ACDC is not text: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_keep_order_and_place_reserved_fields() {
        let block =
            parse_attributes(r#"{"name":"Zoe","i":"EHolder","score":3}"#).expect("attributes");
        let labels: Vec<&str> = block.iter().map(|(l, _)| l).collect();
        assert_eq!(labels, ["d", "i", "name", "score"]);
        assert_eq!(block.issuee(), Some("EHolder"));
    }

    #[test]
    fn attributes_must_be_an_object() {
        assert!(parse_attributes("[1,2]").is_err());
        assert!(parse_attributes("not json").is_err());
    }
}
