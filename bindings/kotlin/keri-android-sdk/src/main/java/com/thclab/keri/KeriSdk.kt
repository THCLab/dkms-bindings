package com.thclab.keri

import com.thclab.keri.uniffi.FfiCredentialStatus
import com.thclab.keri.uniffi.FfiDelegationConfig
import com.thclab.keri.uniffi.FfiDelegationRequest
import com.thclab.keri.uniffi.FfiForward
import com.thclab.keri.uniffi.FfiGroupRotationConfig
import com.thclab.keri.uniffi.FfiIdentifierConfig
import com.thclab.keri.uniffi.FfiIssuedCredential
import com.thclab.keri.uniffi.FfiKelHead
import com.thclab.keri.uniffi.FfiPendingRequest
import com.thclab.keri.uniffi.FfiRotationConfig
import com.thclab.keri.uniffi.FfiSignedEnvelope
import com.thclab.keri.uniffi.FfiVerifiedPayload
import com.thclab.keri.uniffi.KeriMobileSdk
import com.thclab.keri.uniffi.KeyProvider
import com.thclab.keri.uniffi.SignatureAlgo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * High-level Kotlin facade for the KERI mobile SDK.
 *
 * Wraps the UniFFI-generated [KeriMobileSdk] so callers never have to import
 * the `com.thclab.keri.uniffi` package directly. All operations that hit the
 * network or trigger a biometric prompt are `suspend` and safe to call from
 * any coroutine context.
 */
class KeriSdk private constructor(
    private val inner: KeriMobileSdk,
    @Suppress("unused") private val provider: KeyProvider,
) {

    // All UniFFI async calls are hopped to Dispatchers.IO. The generated
    // suspend funs poll the Rust future on whatever thread invoked them; if
    // that thread is Main, any host callback that needs Main (e.g. biometric
    // prompts) deadlocks because the Rust adapter blocks the polling thread
    // waiting for the foreign-callback future to complete.
    suspend fun createIdentifier(
        alias: String,
        witnessUrls: List<String>,
        watcherUrls: List<String>,
        witnessThreshold: ULong,
        algorithm: SignatureAlgo,
    ): String = withContext(Dispatchers.IO) {
        inner.createIdentifier(
            alias,
            FfiIdentifierConfig(witnessUrls, witnessThreshold, watcherUrls, algorithm),
        )
    }

    fun loadIdentifier(alias: String): String = inner.loadIdentifier(alias)
    fun listAliases(): List<String> = inner.listAliases()

    suspend fun sign(alias: String, data: ByteArray): FfiSignedEnvelope =
        withContext(Dispatchers.IO) { inner.sign(alias, data) }

    fun verify(alias: String, cesr: ByteArray): FfiVerifiedPayload =
        inner.verify(alias, cesr)

    /**
     * Verify a **raw** detached-CESR stream (`<payload><signatures>`, payload
     * signed verbatim — what [signToCesr] produces and cyfron-core/mesagkesto
     * use), against the KELs reachable through [alias]. Unlike [verify], it does
     * not require a `{"p":…}` envelope, so it can check a peer's raw-signed
     * payloads (e.g. MLS leaf attestations, channel messages). Throws if the
     * embedded signer's signature does not verify.
     */
    fun verifyFromCesr(alias: String, cesr: ByteArray) =
        inner.verifyFromCesr(alias, cesr)

    /**
     * Rotate [alias]'s keys. [witnessThreshold] `null` keeps the current
     * witness threshold; `0` lets later events stand without receipts.
     */
    suspend fun rotateKeys(
        alias: String,
        witnessToAdd: List<String> = emptyList(),
        witnessToRemove: List<String> = emptyList(),
        witnessThreshold: ULong? = null,
    ) = withContext(Dispatchers.IO) {
        inner.rotateKeys(
            alias,
            FfiRotationConfig(witnessToAdd, witnessToRemove, witnessThreshold),
        )
    }

    /**
     * Drive a KEL rotation event on a multi-sig group AID this alias
     * is a signing member of. Used by the device-removal flow to drop
     * a device's key from the group's signers.
     *
     * For a 1-of-N group this completes on the acting member's
     * signature alone. For k-of-N (k >= 2) the other members co-sign:
     * deliver each returned [FfiForward] to its `to` AID (e.g. through
     * mesagkesto); the recipient passes it to [receiveForwards].
     */
    suspend fun rotateGroup(
        alias: String,
        groupAid: String,
        newParticipants: List<String>,
        newSignatureThreshold: ULong,
        newNextThreshold: ULong? = null,
        witnessToAdd: List<String> = emptyList(),
        witnessToRemove: List<String> = emptyList(),
        witnessThreshold: ULong? = null,
    ): List<FfiForward> = withContext(Dispatchers.IO) {
        inner.rotateGroup(
            alias,
            groupAid,
            FfiGroupRotationConfig(
                newParticipants,
                newSignatureThreshold,
                newNextThreshold,
                witnessToAdd,
                witnessToRemove,
                witnessThreshold,
            ),
        )
    }

    /**
     * The current signing keys of [groupAid] (CESR) as [alias]'s store
     * knows them — the set a partial-reveal rotation diffs against.
     */
    fun groupCurrentKeys(alias: String, groupAid: String): List<String> =
        inner.groupCurrentKeys(alias, groupAid)

    /**
     * Partial-reveal rotation of a group this alias is a current member of:
     * [revealedKeysCesr] become the current keys (each pre-committed),
     * [nextKeysCesr] the next-key set, at next threshold 1, signed by this
     * alias alone. How a device drops a sibling's slot key — [rotateGroup]
     * resolves participants by their KELs, and a group of bare slot keys has
     * none, so it keeps the key set intact. Returns the new sequence number.
     */
    suspend fun rotateRevealGroupMembers(
        alias: String,
        groupAid: String,
        revealedKeysCesr: List<String>,
        nextKeysCesr: List<String>,
    ): ULong = withContext(Dispatchers.IO) {
        inner.rotateRevealGroupMembers(alias, groupAid, revealedKeysCesr, nextKeysCesr)
    }

    // ── Adding devices ──────────────────────────────────────────────
    //
    // Ask for the fingerprint once first (AndroidKeystoreKeyProvider.authorize):
    // each of these signs one or more events.

    /**
     * Approve a delegated inception: anchor [dipCesr]'s seal in its
     * delegator's KEL, signed at this device's position in the current key
     * set, and publish it. [alias] is the identity alias on the phone that
     * created the identity, or this phone's member alias on one that joined
     * it. Returns the signed `ixn` the delegatee passes to
     * [finalizeDelegation].
     */
    suspend fun approveDelegation(alias: String, dipCesr: String): String =
        withContext(Dispatchers.IO) { inner.approveDelegation(alias, dipCesr) }

    /**
     * Turn the single-key identity [alias] into a 1-of-2 device group of
     * [memberAlias]'s key (this device's Device AID) and [joinerPubkey]. From
     * then on [alias] signs with [memberAlias]'s key. Returns the member key.
     * Re-run after an interruption to finish.
     */
    suspend fun migrateSingleToGroup(alias: String, memberAlias: String, joinerPubkey: String): String =
        withContext(Dispatchers.IO) { inner.migrateSingleToGroup(alias, memberAlias, joinerPubkey) }

    /**
     * Add [joinerPubkey] to the 1-of-N device group [groupAid] in two
     * rotations, acting as [alias] (the identity alias, or a member alias that
     * knows the group's KEL). Returns the group's sequence number. Re-run
     * after an interruption to finish.
     */
    suspend fun addGroupMember(alias: String, groupAid: String, joinerPubkey: String): ULong =
        withContext(Dispatchers.IO) { inner.addGroupMember(alias, groupAid, joinerPubkey) }

    // ── Credentials (ACDC 2.0, one registry per credential) ─────────
    //
    // Presentation-based: the issuer hands the holder a presentation (the
    // ACDC with its registry), the holder shows it to verifiers, and a
    // verifier judges it offline against the issuer's KEL. There is no
    // network status check — a revocation is seen once the revoked
    // presentation is shown.

    /**
     * Issue a credential of the schema with SAID [schema] carrying
     * [attributesJson] (a JSON object; an `"i"` field targets a holder AID).
     * Hand [FfiIssuedCredential.presentation] to the holder.
     *
     * [FfiIssuedCredential.blinding] is the registry's secret salt and is
     * **not kept by the SDK**: store it securely (e.g. encrypted with a
     * Keystore key) — [revokeCredential] needs it.
     */
    suspend fun issueCredential(
        alias: String,
        schema: String,
        attributesJson: String,
    ): FfiIssuedCredential = withContext(Dispatchers.IO) {
        inner.issueCredential(alias, schema, attributesJson)
    }

    /**
     * Revoke a credential [alias] issued, given its [presentation] and the
     * [blinding] returned by [issueCredential]. Returns the presentation in
     * the revoked state; deliver it to the holder.
     */
    suspend fun revokeCredential(
        alias: String,
        presentation: ByteArray,
        blinding: String,
    ): ByteArray = withContext(Dispatchers.IO) {
        inner.revokeCredential(alias, presentation, blinding)
    }

    /**
     * Judge a presented credential against its issuer's key history as
     * known to this store's identities and contacts. Purely local.
     * `Indeterminate` usually means the issuer's KEL is missing or stale:
     * [importContact] / [queryKelFor] the issuer and retry.
     */
    fun verifyCredential(presentation: ByteArray): FfiCredentialStatus =
        inner.verifyCredential(presentation)

    // ── Forwards ────────────────────────────────────────────────────
    //
    // Witnesses keep no mailbox: group events to co-sign and delegation
    // requests come back from the calls that make them as [FfiForward]s for
    // the app to deliver (e.g. through mesagkesto).

    /**
     * Take a forward delivered to [alias] (its `message`) and return the
     * requests that need this identifier's decision. The senders' KELs
     * must be known locally.
     */
    suspend fun receiveForwards(alias: String, message: ByteArray): List<FfiPendingRequest> =
        withContext(Dispatchers.IO) { inner.receiveForwards(alias, message) }

    // ── High-level facade ───────────────────────────────────────────
    //
    // Mirror the keriox-sdk `Keri` facade so callers get the same
    // "list my identities / verify against anyone / import by URL or KEL"
    // ergonomics. See
    // FACADE_PARITY.md in the keri-kotlin crate for what the facade covers
    // that this binding does not yet expose.

    /**
     * Aliases of the identities this store controls — own identities only,
     * excluding imported contacts and bookkeeping aliases. Use [listAliases]
     * for the unfiltered set.
     */
    fun listIdentities(): List<String> = inner.listIdentities()

    /**
     * Verify a signed CESR message against every identity and contact this
     * store knows, returning the payload and proven signer. Purely local —
     * no network. Throws when the signer is unknown (import them first with
     * [importContact]) or the signature does not match. Use [verify] when the
     * signing alias is already known.
     */
    fun verifyAny(cesr: ByteArray): FfiVerifiedPayload = inner.verifyAny(cesr)

    /**
     * Import another party's identity so their signatures verify. [source] is
     * either their OOBI URL (`…/oobi/<id>[/witness/<eid>]`, fetched from the
     * witness) or their raw key-history CESR string (fully offline — the same
     * bytes a QR invite carries). Returns the imported id; re-importing later
     * picks up their key rotations.
     */
    suspend fun importContact(source: String): String =
        withContext(Dispatchers.IO) { inner.importContact(source) }

    /**
     * Joiner side of an out-of-band delegated-AID pairing.
     *
     * Step 1 — ingest the delegator's KEL bytes (the QR invite carries
     * them inline) so the delegator's seal can be validated locally
     * later. Must be preceded by [requestDelegation] which mints the
     * alias.
     */
    suspend fun importDelegatorKel(alias: String, kelCesr: String) =
        withContext(Dispatchers.IO) { inner.importDelegatorKel(alias, kelCesr) }

    /**
     * Ingest a peer's KEL (CESR bytes) into [alias]'s local store and
     * **process** it into verifiable key state, so a later [verifyCesrForAid]
     * for that peer resolves locally without a watcher/witness round-trip.
     * Goes through the same `process_stream` the desktop uses; unlike
     * [importDelegatorKel] (which only persists notices), this establishes the
     * state signature verification needs. Used to ingest the self-certifying
     * KEL carried inside a peer's published MLS key bundle.
     */
    suspend fun importKel(alias: String, kelCesr: ByteArray) =
        withContext(Dispatchers.IO) { inner.importKel(alias, kelCesr) }

    /**
     * Step 2 — mint a delegated AID under [alias] delegated by
     * [delegatorAid]. Returns the delegated prefix and the CESR `dip`
     * event for out-of-band transport to the delegator.
     *
     * Witness lists are typically empty for QR-based pairings — the
     * primary device carries the full KEL inside the invite, so no
     * witness round-trip is needed during the exchange.
     */
    suspend fun requestDelegation(
        alias: String,
        delegatorAid: String,
        witnessUrls: List<String> = emptyList(),
        witnessThreshold: ULong = 0u,
        algorithm: SignatureAlgo,
    ): FfiDelegationRequest = withContext(Dispatchers.IO) {
        inner.requestDelegation(
            alias,
            FfiDelegationConfig(delegatorAid, witnessUrls, witnessThreshold, algorithm),
        )
    }

    /**
     * Step 3 — apply the delegator's signed `ixn` (CESR) returned by
     * the primary to the alias's escrowed `dip`, finalising the
     * delegated AID.
     */
    suspend fun finalizeDelegation(alias: String, delegatorSealCesr: String) =
        withContext(Dispatchers.IO) { inner.finalizeDelegation(alias, delegatorSealCesr) }

    /**
     * Publish a finalised delegated AID's `dip` to its witnesses so a
     * remote watcher can fetch the KEL. The out-of-band pairing flow
     * completes the `dip` locally only; without this a third party
     * resolving the AID through a watcher gets `KELNotFound`. Call
     * after [finalizeDelegation]. Requires the AID to have been minted
     * with witnesses and the delegator KEL to be present locally.
     */
    suspend fun publishDelegationToWitnesses(alias: String, delegatorAid: String) =
        withContext(Dispatchers.IO) { inner.publishDelegationToWitnesses(alias, delegatorAid) }

    /**
     * Atomic combo of [requestDelegation] + [importDelegatorKel] so
     * the redb on `<alias>/db` stays open under one Controller for
     * both phases. Use this in QR-pairing flows where the two
     * operations would otherwise happen across separate FFI calls
     * and race on the redb in-process lock registry.
     */
    suspend fun requestDelegationWithKel(
        alias: String,
        delegatorAid: String,
        delegatorKelCesr: String,
        witnessUrls: List<String> = emptyList(),
        witnessThreshold: ULong = 0u,
        algorithm: SignatureAlgo,
    ): FfiDelegationRequest = withContext(Dispatchers.IO) {
        inner.requestDelegationWithKel(
            alias,
            FfiDelegationConfig(delegatorAid, witnessUrls, witnessThreshold, algorithm),
            delegatorKelCesr,
        )
    }

    fun showKel(alias: String): String = inner.showKel(alias)

    /**
     * Export the CESR-encoded KEL for `aid`, read from `viaAlias`'s
     * redb. Used by higher-level callers (cyfron-core / cyfron-mobile-ffi)
     * that want to parse the byte stream into a human-readable event
     * summary for a UI. Throws when no KEL is stored locally for `aid`
     * under `viaAlias`.
     */
    fun exportKelCesrFor(viaAlias: String, aid: String): ByteArray =
        inner.exportKelCesrFor(viaAlias, aid)

    // ── Watcher / KEL discovery surface ─────────────────────────────
    //
    // These mirror cyfron_core::keri::KeriController's same-named methods
    // so messaging code that runs in-process on the phone produces the
    // same wire output as the desktop daemon.

    /**
     * LocationScheme JSON strings for the witnesses configured for
     * `alias`, in creation order. Each element is a JSON object
     * `{eid, scheme, url}` — the OOBI-array element shape mesagkesto
     * register/authenticate expect.
     */
    fun listWitnesses(alias: String): List<String> = inner.listWitnesses(alias)

    /** AID prefixes of the watchers configured for `alias`. */
    fun listWatchers(alias: String): List<String> = inner.listWatchers(alias)

    /**
     * LocationScheme JSON strings for the watchers configured for
     * `alias`, in authorisation order. Each entry is a JSON object
     * `{eid, scheme, url}` — same shape as [listWitnesses]. Empty for
     * aliases that pre-date watcher persistence.
     */
    fun listWatcherLocations(alias: String): List<String> =
        inner.listWatcherLocations(alias)

    /**
     * [alias]'s signed watcher end-role as CESR, or null when it has
     * authorized no watcher. A device joining the identity cannot sign one
     * for the group, so the approver hands it this.
     */
    fun exportWatcherEndrole(alias: String): String? = inner.exportWatcherEndrole(alias)

    /** Whether `alias` has at least one watcher. Auth gates on this. */
    fun hasWatcher(alias: String): Boolean = inner.hasWatcher(alias)

    /**
     * Authorise an additional watcher for `alias` post-creation.
     * Resolves the OOBI at `watcherUrl`, signs the end-role reply, and
     * appends the LocationScheme to the persisted list so subsequent
     * [listWatcherLocations] calls reflect it.
     */
    suspend fun addWatcher(alias: String, watcherUrl: String) =
        withContext(Dispatchers.IO) { inner.addWatcher(alias, watcherUrl) }

    /**
     * Drop a watcher from `alias`'s persisted list, identified by
     * `watcherEid` (the EID field of its LocationScheme). Config-layer
     * remove only — the device stops querying it and
     * [listWatcherLocations] no longer includes it. Idempotent: a no-op
     * if no entry with that EID is present.
     */
    fun removeWatcher(alias: String, watcherEid: String) =
        inner.removeWatcher(alias, watcherEid)

    /** (sn, said) of the latest KEL event known for `aid` under `viaAlias`. */
    fun kelHead(viaAlias: String, aid: String): FfiKelHead? =
        inner.kelHead(viaAlias, aid)

    /**
     * Ask `viaAlias`'s watcher(s) to refresh and import `targetAid`'s KEL.
     * Returns only after a watcher responded and a KEL is stored locally.
     */
    suspend fun queryKelFor(viaAlias: String, targetAid: String) =
        withContext(Dispatchers.IO) { inner.queryKelFor(viaAlias, targetAid) }

    /**
     * Record an OOBI in `viaAlias`'s local controller. Accepts a
     * LocationScheme JSON (`{eid, scheme, url}`) or an EndRole JSON
     * (`{cid, eid, role}`). First step of the cyfron peer-onboarding
     * chain: resolveOobi → sendOobiToWatcher → queryKelFor.
     */
    suspend fun resolveOobi(viaAlias: String, oobiJson: String) =
        withContext(Dispatchers.IO) { inner.resolveOobi(viaAlias, oobiJson) }

    /**
     * Push an OOBI to `viaAlias`'s authorised watcher so the watcher
     * can fetch / verify the referenced KEL on demand. Without this
     * step `queryKelFor` returns `InvalidSignature` (the watcher
     * can't validate a KEL it never fetched).
     */
    suspend fun sendOobiToWatcher(viaAlias: String, oobiJson: String) =
        withContext(Dispatchers.IO) { inner.sendOobiToWatcher(viaAlias, oobiJson) }

    /**
     * Sign `json` and return mesagkesto's expected wire form
     * `<JSON_payload><CESR_signatures>` concatenated. Payload is the
     * exact bytes the caller passed in — no `{"p":…}` envelope.
     */
    suspend fun signToCesr(alias: String, json: String): String =
        withContext(Dispatchers.IO) { inner.signToCesr(alias, json) }

    /**
     * Sign attributed to [groupAid] — a multi-sig identifier whose
     * current key set includes this alias's key — rather than to the
     * alias's own identifier.
     *
     * [signToCesr] speaks for the alias itself. A device that
     * participates in a shared identity through its own key has to
     * speak for that identity: anyone verifying resolves the
     * identity's key state and rejects a signature attributed to
     * somebody else, even when the key is one the identity authorises.
     */
    suspend fun signToCesrAsGroup(alias: String, groupAid: String, json: String): String =
        withContext(Dispatchers.IO) { inner.signToCesrAsGroup(alias, groupAid, json) }

    fun wipe() = inner.wipe()

    /**
     * Delete a single identifier (recursively forgets `<db>/<alias>`).
     * Use to roll back a half-minted delegated AID when a device-join
     * fails before completion so retries don't pile up orphans.
     */
    fun deleteIdentifier(alias: String) = inner.deleteIdentifier(alias)

    companion object {
        /**
         * Open (or create) a KERI store at [dbPath] and bind the host key
         * provider. The provider must be set before any identifier operation;
         * passing it here makes registration impossible to forget.
         */
        fun open(dbPath: String, provider: KeyProvider): KeriSdk {
            val inner = KeriMobileSdk(dbPath)
            inner.registerKeyProvider(provider)
            return KeriSdk(inner, provider)
        }
    }
}
