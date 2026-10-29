# keri-kotlin

Native Android binding for the KERI mobile SDK. No Flutter — Rust core
(`keri-sdk`) exposed to Kotlin via [UniFFI 0.31](https://mozilla.github.io/uniffi-rs/),
with the existing Android Keystore + biometric backends from the Flutter
plugin ported over verbatim.

## Layout

- `keri-kotlin/` — Rust crate (`cdylib`). UniFFI procmacros expose
  `KeriMobileSdk` and the `KeyProvider` callback interface.
- `keri-android-sdk/` — Android library module producing the `KeriSdk` AAR.
  Bundles the generated UniFFI Kotlin, the Keystore/Biometric backends and a
  default `AndroidKeystoreKeyProvider` implementation.
- `example-app/` — Jetpack Compose app demonstrating the full identifier
  lifecycle.

## Prerequisites

- Rust toolchain + `rustup target add aarch64-linux-android x86_64-linux-android`
- `cargo install cargo-ndk`
- Android NDK r26+ (`ANDROID_NDK_HOME` set)
- Android SDK with platform 36, build-tools, JDK 17
- A device or emulator running Android 11+ (API 30, required for Ed25519 in
  AndroidKeyStore)

## Build

```bash
make rust       # cross-compile libuniffi_keri.so for arm64-v8a + x86_64
make bindgen    # generate Kotlin from the .so
make sdk        # assemble the AAR
make app        # build the example APK
make install    # install on a connected device / emulator
```

Or simply `./gradlew :example-app:installDebug` — the `cargoBuild` Gradle task
shells out to `make rust bindgen` automatically before the Android build.

## Biometric prompts and the foreground requirement

Signing with either backend can raise a `BiometricPrompt` (P-256 keys are
time-bound to biometric auth; Ed25519 seeds are unlocked through one). A
prompt can only be hosted by a `FragmentActivity` that is RESUMED and has
not yet saved its instance state — androidx.biometric otherwise drops the
`authenticate()` call without invoking any callback, which would leave the
suspended `KeyProvider.sign` (and the Rust `block_on` awaiting it) hanging
forever. `BiometricGate` therefore pre-checks the activity before every
prompt and fails the operation with a `KeyProviderException` instead.

Practical consequence for hosts: a sign requested while your app is in the
background fails fast with "activity not resumed / state saved; cannot show
biometric prompt". Treat it as an auth-required error and retry the next
time the user is in the foreground; do not hold app-wide locks across a
sign call expecting it to block until the user authenticates.

## Credentials and forwards

Credentials are ACDC 2.0, each with a registry of its own, and are
presentation-based (there is no TEL and no network status check):

- `issueCredential(alias, schema, attributesJson)` returns an
  `FfiIssuedCredential`. Hand its `presentation` to the holder. Store its
  `blinding` (the registry's secret salt) securely yourself; the SDK does
  not keep it, and revoking needs it.
- `revokeCredential(alias, presentation, blinding)` returns the revoked
  presentation. Deliver it to the holder, because verifiers see a
  revocation only once it is presented to them.
- `verifyCredential(presentation)` judges a presented credential offline
  against the issuer's KEL and returns `Valid`, `Revoked`,
  `Indeterminate(reason)` (import or refresh the issuer and retry) or
  `Rejected(reason)`.

Witnesses keep no mailbox. Calls that produce messages for other parties
(for example `rotateGroup` for a k-of-N group) return
`FfiForward { to, message }` values, and the app delivers each one to `to`,
for instance through mesagkesto. The recipient passes the delivered
`message` to `receiveForwards(alias, message)`, which returns the pending
requests (delegation or multisig) that need its decision.

See `keri-kotlin/FACADE_PARITY.md` for how the binding maps onto keriox-sdk.

## Default endpoints

The example app uses the project's cloud witnesses + watcher out of the box:

- `https://witness1.dkms.colossi.network`
- `https://witness2.dkms.colossi.network`
- `https://witness3.dkms.colossi.network`
- `https://watcher.dkms.colossi.network`

Type a single URL into the "Custom endpoint" field (for example
`http://10.0.2.2:3232` for a local `dkms-bin` running on the host machine) to
override every default.

## Footprint

A per-ABI release APK lands around 18–22 MB vs ~28–32 MB for the equivalent
Flutter example — the Flutter engine and Dart AOT image are gone; the Rust
`.so` (~14 MB) remains the dominant cost.
