#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiIdentifierConfig {
    pub witness_urls: Vec<String>,
    pub witness_threshold: u64,
    pub watcher_urls: Vec<String>,
    pub algorithm: crate::key_provider::SignatureAlgo,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiRotationConfig {
    pub witness_to_add: Vec<String>,
    pub witness_to_remove: Vec<String>,
    /// New witness signing threshold. None keeps the current one; an
    /// explicit `Some(0)` lets later events stand without receipts.
    pub witness_threshold: Option<u64>,
}

/// Inputs for `KeriMobileSdk::rotate_group`. Drives a KEL rotation
/// event on a multi-sig group AID — the same primitive multi-device
/// removal builds on top of. `new_participants` is the post-rotation
/// member set; passing it minus the device being removed produces a
/// rotation that drops that key.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiGroupRotationConfig {
    /// Full post-rotation member set, as AID prefix strings. Caller
    /// must include themselves if they remain a signer.
    pub new_participants: Vec<String>,
    /// Number of signatures required to authorise group events after rotation.
    pub new_signature_threshold: u64,
    /// New pre-rotation threshold. When None, defaults to `new_signature_threshold`.
    pub new_next_threshold: Option<u64>,
    pub witness_to_add: Vec<String>,
    pub witness_to_remove: Vec<String>,
    /// New witness signing threshold. None preserves the group's current threshold.
    pub witness_threshold: Option<u64>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiSignedEnvelope {
    pub payload: Vec<u8>,
    pub cesr: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiVerifiedPayload {
    pub payload: Vec<u8>,
    pub signer_id: String,
}

/// What a verifier concludes about a presented credential, as returned by
/// `KeriMobileSdk::verify_credential`. Judged offline against the issuer's
/// key history as known locally: the state is the state presented, so a
/// revocation is seen only once the revoked presentation is shown.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiCredentialStatus {
    /// Issued and not revoked, as presented.
    Valid,
    /// Revoked by its issuer.
    Revoked,
    /// Not decidable yet, typically because the issuer's key history known
    /// here does not hold the events anchoring the presented registry.
    /// Refresh the issuer (`import_contact` / `query_kel_for`) and retry.
    Indeterminate { reason: String },
    /// The presentation does not hold: a broken or forked registry, a state
    /// that is not this credential's, or an issuer the policy refuses.
    Rejected { reason: String },
}

/// Returned by `KeriMobileSdk::issue_credential`.
///
/// `presentation` is what the holder shows verifiers; `blinding` is the
/// registry's secret salt. The bindings do not keep `blinding`: the app
/// must store it securely (it is needed to revoke the credential) and share
/// it only with the holder.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiIssuedCredential {
    /// SAID of the ACDC.
    pub said: String,
    /// SAID of the credential's own registry (the ACDC's `rd`).
    pub registry: String,
    /// The ACDC as issued (JSON text).
    pub acdc: String,
    /// The ACDC with its registry disclosure, as one CESR stream.
    pub presentation: Vec<u8>,
    /// The registry blinding salt (qb64). Secret.
    pub blinding: String,
}

/// A message the app must deliver to the identifier `to` (an AID prefix),
/// for instance through mesagkesto. Witnesses keep no mailbox: group events
/// to co-sign and delegation requests travel as forwards. The recipient
/// hands `message` to `KeriMobileSdk::receive_forwards`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiForward {
    pub to: String,
    pub message: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPendingRequestKind {
    /// A delegatee asks this identifier to approve its delegated event.
    Delegation,
    /// Another member of a group asks this identifier to co-sign a group
    /// event.
    Multisig,
}

/// A request found in delivered forwards that needs this identifier's
/// decision. Returned by `KeriMobileSdk::receive_forwards`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPendingRequest {
    pub kind: FfiPendingRequestKind,
    /// The delegatee's AID (delegation) or the group's AID (multisig).
    pub identifier: String,
    /// The key event awaiting approval or co-signature (serialized event).
    pub event: String,
    /// The exchange message that carried it (serialized exchange).
    pub exchange: String,
}

/// Inputs for `KeriMobileSdk::request_delegation`. The joiner side
/// of a device-pairing wizard uses this to ask its local key store
/// to mint a delegated AID and produce the `dip` event for
/// out-of-band transport to the delegator.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiDelegationConfig {
    /// Delegator's AID prefix (e.g. the primary device's main AID).
    pub delegator_aid: String,
    /// Witness LocationScheme URLs for the delegated AID. May be
    /// empty for fully out-of-band pairings (the cyfron QR flow does
    /// not configure witnesses on the joiner side).
    pub witness_urls: Vec<String>,
    /// k-of-N witness signing threshold for the delegated AID.
    pub witness_threshold: u64,
    /// Signing algorithm for the delegated AID's current key.
    pub algorithm: crate::key_provider::SignatureAlgo,
}

/// Returned by `KeriMobileSdk::request_delegation`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiDelegationRequest {
    /// Freshly-created delegated AID, as a string prefix.
    pub delegated_aid: String,
    /// CESR-encoded `dip` event ready to send out-of-band to the
    /// delegator. The delegator counter-signs an `ixn` anchoring
    /// this event's SAID and returns it for
    /// `finalize_delegation`.
    pub dip_cesr: String,
}

/// Pair returned by [`KeriMobileSdk::kel_head`] — sequence number and
/// SAID of the latest known KEL event for an AID, as observed under
/// the looking-up alias's view.
///
/// Mirrors `cyfron_core::keri::KeriController::kel_head`'s
/// `Option<(u64, String)>` return so callers that need to gate /
/// compare against a pinned head see identical values across the
/// desktop and mobile paths.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiKelHead {
    pub sn: u64,
    pub said: String,
}
