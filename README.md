<p align="center">
  <a href="https://quid.dance/projects/tessera/"><img src=".github/logo.svg" alt="Tessera logo" width="112" height="112"></a>
</p>

<h1 align="center">Tessera</h1>

<p align="center">
  <strong>A headless Rust SDK for account and device management</strong>
</p>

<p align="center">
  <a href="https://github.com/quiddance/tessera/actions/workflows/sdk.yml"><img src="https://github.com/quiddance/tessera/actions/workflows/sdk.yml/badge.svg?branch=main" alt="Tessera CI"></a>
  <a href="#build-the-sdk"><img src="https://img.shields.io/badge/Rust-1.96-baa4ff" alt="Rust 1.96"></a>
  <a href="#release-gates"><img src="https://img.shields.io/badge/status-development%20only-ffb477" alt="Development only"></a>
</p>

<p align="center">
  <a href="https://quid.dance/docs/tessera/">Documentation</a> &nbsp;·&nbsp;
  <a href="#build-the-sdk">Build</a> &nbsp;·&nbsp;
  <a href="include/tessera.h">Native API</a> &nbsp;·&nbsp;
  <a href="#checking-a-recovery-kit">Recovery</a> &nbsp;·&nbsp;
  <a href="https://github.com/quiddance/tessera-protocol">Protocol</a>
</p>

---

Tessera handles account registration, device access and recovery for native apps. The app owns the screens and asks the user to confirm changes. Tessera keeps the local account state, checks the provider's account history and records unfinished work so the app can resume after a disconnect.

> [!IMPORTANT]
> Development only. The default build supports one device. Enrolling another device requires an explicit preview build. There is no authorized production endpoint or SDK distribution.

## Choose an integration

| If you need to | Start here |
| --- | --- |
| Add an account to a native app | [Native adapter](#native-adapter) and [C API](include/tessera.h) |
| Supply your own networking or storage | [Portable Rust SDK](#portable-sdk) |
| Show progress or handle an interruption | [Operation progress and retries](#operation-progress-and-retries) |
| Help someone regain access | [Checking a recovery kit](#checking-a-recovery-kit) |
| Implement a provider | [Wire crate](wire/) and [protocol specification](https://github.com/quiddance/tessera-protocol) |

The SDK has no browser or UI dependency. The server shares only the wire crate.

## Build the SDK

Use Rust 1.96. Tessera expects [Custos](https://github.com/quiddance/custos) beside its checkout. From a directory that contains neither repository, clone both and select the Custos revision used in CI.

```sh
git clone https://github.com/quiddance/custos.git
git -C custos checkout --detach 14482428dc3794b987658c486f6d2fc46c2d388d
git clone https://github.com/quiddance/tessera.git
cd tessera
cargo check --locked --workspace --no-default-features
```

This checks the portable core. To test the default native build and C interface on macOS, run the following commands in the same checkout.

~~~sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
TESSERA_PROVIDER=https://identity.example cargo build --locked --release
cc -Iinclude tests/abi.c -Ltarget/release -ltessera -o target/abi
target/abi
~~~

The example domain is deliberately non-operational. Set `TESSERA_PROVIDER` to a reviewed HTTPS origin at compile time. An unset or invalid origin disables the native provider. The default `Https` transport uses built-in trust roots and refuses redirects. A custom `Transport` must enforce the same TLS, origin, redirect, timeout, body size and error policies. Keep request and response headers and bodies out of logs.

The [test fixtures](tests/fixtures/) include a byte-for-byte snapshot of the version 1 vector from tessera-protocol revision `24a6119`. Compare it with [independently reproduced output](https://github.com/quiddance/tessera-protocol#check-an-implementation) before updating it. The SDK build requires no cross-repository credentials.

## Loopback development build

For isolated native testing, run `tools/local up` and `tools/local sdk` from a sibling QD Cloud checkout with the host build tooling. The second command builds this library with `TESSERA_PROVIDER=https://identity.localhost` and `TESSERA_DEV_CA` set to the absolute path of the server's exported public PEM certificate. Other provider values fail the build when the CA variable is set. Keep the signing key in the server's local CA volume. Never install this CA in the system trust store.

Only this development build sends native HTTPS requests for that origin to 127.0.0.1:18443, bypassing proxies and trusting only the embedded CA. The signed origin, hostname verification and TLS 1.3 requirement remain unchanged. See `build.rs`, `src/client.rs` and the [reqwest client builder](https://docs.rs/reqwest/0.12.28/reqwest/struct.ClientBuilder.html). Rebuild after replacing the CA. Use separate test stores and recovery kits. Run `tools/local check` in QD Cloud for the live two-installation test.

Do not ship the loopback library. Unset `TESSERA_DEV_CA` and rebuild with the intended provider before packaging a client.

## Lifecycle

Call only following an explicit service selection. Use one Store per app and canonical provider under a private directory. Pass an OS-protected, create-only custos::KeyStore. Rust clients open Client with the same origin. Prepare an activation Draft, export to an offline file and verify exact readback via commit_draft before resume. Rotation uses replacement then rotate with the new readback. Keep both files until confirmation. For a new takeover, preview the recovery kit, explain the impact and require confirmation of the reviewed membership as described below. Never store a kit in the app database. Never send it over HTTP. Lost device and kit means permanent loss.

The macOS keychain wrapper protects a random local wrapping key. Each save uses fresh 32-byte HKDF salt and 24-byte nonce, with origin namespace and revision authenticated. Identity secrets live inside an XChaCha20-Poly1305 SQLite ciphertext. Writes use revision CAS. This is software key custody. It does not claim Secure Enclave signing, protection from a compromised host, or detection of whole-database rollback. Back up the kit separately. Errors preserve existing data. A failed first save may leave an orphaned credential. No automatic key deletion or plaintext fallback.

The shared client uses the lifecycle extension of the V1 draft. Call resume after reopening, interruption or session refusal. The client proves its encrypted checkpoint, verifies ordered pages of up to 64 records and proves its updated head before accepting a session. Old encrypted rows retain the original pin and migrate after verified replay. Changes are persisted before submission. Verify inclusion before reporting success. A competing change returns Conflict and requires a new user decision. If a takeover loses, RecoveryRequired allows a new explicit recovery for the same identity. Never loop on Conflict. For an interrupted takeover try resume first, then request the active kit again if necessary. Rotate after successful takeover.

set_permissions updates a device’s rights. close_identity requires the exact identity identifier after user confirmation. A confirmed close leaves a local tombstone. It neither cancels billing nor erases local data. lock clears the live session and membership view. Drop the client to release the store. The local checkpoint includes previously used identifiers. The encrypted row budget is 8 MiB. A single history or refresh pass has a 120-second work budget checked between pages. Oversized, incomplete and throttled work can prevent progress and never authorizes a fallback. Isolated clients cannot detect all server forks or establish global freshness without witnesses.

## Checking a recovery kit

Use the two-step API for new integrations. An explicit preview checks a backup without enrolling a device or removing anyone. The provider receives signed challenge and history requests and can observe the identity and timing. No kit bytes leave the device. Preview never submits a takeover, obtains a device session, reconciles a pending change or writes an identity record.

1. Parse the selected kit with `Kit::parse` and the configured origin. This local check verifies syntax, canonical encoding, provider and checksum. It cannot establish current authority.
2. On a saved installation call `Client::preview_recovery` to include the authenticated checkpoint or legacy pin. Use `Kit::preview_new_device` only where there is no prior evidence. Resolve pending state separately. The provider must return ordered signed history consistent with the pin, the kit identity, the recovery generation and both derived public keys. Any session token in a recovery page is invalid.
3. Display the generation, revision and affected device count. A preview on an existing connected or locked device is for checking the backup only. If `can_recover` is true, explain that restoring removes access for every previously authorized device. A user who only wanted to check their backup can stop here.
4. After explicit approval call `Client::recover_confirmed` with the same kit and the exact returned `head`. This fetches and verifies history again. A different verified head stops the operation before signing a new takeover. The signed transition binds the reviewed predecessor, including if another writer races the submission. Never silently repeat a confirmation or fall back to a direct takeover after an error.
5. If a response is lost, reopen and call `resume` first. Do not reuse a preview while a change is pending. Only an explicit retry of an interrupted takeover should use the existing `recover_and_revoke_all` reconciliation flow. A new decision requires a new preview. Recommend replacing the kit after successful recovery.

The preview is a point-in-time check. It cannot establish global freshness against a withholding or equivocating provider. A read-only check does not advance the saved pin. Treat the head as sensitive metadata and keep it in memory only. It is a comparison value, never a credential. The host owns user confirmation.

### Native recovery jobs

Use `tessera_preview_recovery_v1(database, kit)` and `tessera_recover_confirmed_v1(database, kit, confirmed_head)` with the existing poll and release calls. Supply the same absolute paths for both operations. An existing saved identity is opened read-only for preview and may require access to the platform key store. A new installation needs no database or key creation for preview. Confirmation may initialize storage. Failed kit parsing returns before opening the store.

On `pendingRecovery`, request the current kit and explicit consent to resume. Call `tessera_resume_recovery_v1(database, kit)` only for that retry. It opens existing storage and requires a pending takeover. A lost reply can be reconciled without submitting the takeover again. On conflict refresh and review any new decision. Never use command 2 as a retry.

The preview returns `state` equal to `recoveryPreview`, plus `generation`, `revision`, `deviceCount`, `canRecover` and `head` (unpadded base64url). A confirmed result returns `state` equal to `recovered`, plus `generation` and `revision`. Refresh separately for service state. Existing command 2 retains direct takeover semantics for compatibility and must never be used as a backup check.

Run `cargo test --locked --all-features recovery` for the synthetic relay and native storage fixtures. They cover multi-page history, mismatched recovery keys, stale decisions, read-only reopening, unexpected tokens, denied or offline operations and a lost takeover reply. The independent protocol encoding vector intentionally has a different encryption recipient. The success fixture signs a separate synthetic genesis with matching keys.

## Operation progress and retries

In Rust, wrap one SDK future in `operation::observe`. For example, `let (progress, task) = observe(client.resume());` returns a cloneable reader and a future to await. Read `progress.snapshot()` from a separate task while the operation runs and after completion. The reader cannot drive the operation. Drop the future to stop waiting. Each poll installs a scope for that operation and restores the previous scope on return. Wrap each concurrent operation separately. Work spawned independently by a custom transport is outside the scope. Call `operation::http_status` inside the observed transport future to apply the same HTTP mapping as the built-in adapter.

In C, every job exposes `tessera_job_status_v1`. Pass a live job and a writable `TesseraJobStatusV1`. The caller owns this fixed-size value and serializes all calls for that job. Snapshots do not consume the result. Continue calling `tessera_poll_v1` until it returns a terminal result, optionally read status again and release exactly once. A terminal snapshot can become visible just before the result reaches the queue. No callback or status subscription needs cleanup.

- **Stage** identifies the latest local or remote step. The verified page counter increases only after validating a nonempty history page. The same job can perform several passes. The total is unknown. Do not infer a completion percentage.
- **Outcome** distinguishes running, complete, partial, failed and cancelled. A partial native result can include verified membership while subscription lookup failed, or indicate an unresolved change. Inspect both the returned payload and the status. Only the authenticated result establishes rights.
- **Expiry** identifies the active history budget, session window or preview pairing window. In C, `remaining_ms` rounds down and has meaning only while an expiry kind is present. Deadlines count down during suspension. A zero budget cannot interrupt synchronous disk I/O or an outstanding request. The history budget applies per pass. A finished job clears its deadline. In Rust, `Client::session_remaining` reports the existing conservative 295-second use window, returning None without a session and zero when expired. Preview reservation and applicant handles expose `remaining` and `progress`. No enrollment capability is implied.
- **Cancellation** via `tessera_cancel_v1` requests a cooperative stop without freeing the job. Repeat requests are harmless while the handle is live. A winning cancellation yields poll code −7. An operation that finishes first retains its result. Local changes or network requests may already have committed. Never treat cancellation as rollback.

On 13 December 2026 the retry-only C entry point was exercised by the Aven macOS adapter and synthetic SDK tests. The relay reproduced a lost reply after a committed takeover. Resume retrieved the existing result, and another retry failed without submitting a second takeover. Missing storage did not create a database. The updated tests passed on macOS ARM64 (35 all-feature Rust tests), Windows 11 and Ubuntu 24.04 (34 native tests per ARM64 and emulated x64 build), with release C consumers and a Swift import check on macOS. Live provider and payment testing remain separate.

### Choosing the next action

| Action | Host behavior |
| --- | --- |
| None | No retry recommendation. Correct invalid input or handle refusal and unsupported capabilities explicitly. |
| RetryRead | After the delay, offer a new read of the failed step, such as a preview or membership refresh. Never repeat a compound or destructive command on this advice. |
| Refresh | A change may already exist. Check status and reconcile pending state before a new decision. Keep recovery files. |
| Review | Resolve a conflict using fresh verified state and new user confirmation. |
| CheckStorage | Check the protected store or selected path. Preserve existing keys and files. |

Retry delays are local guidance. No automatic retries are scheduled. HTTP 429 reports Throttled with a minimum wait of 60 seconds. Transient provider and connection failures default to five seconds. Decimal Retry-After seconds can extend the wait to 24 hours. Unsupported header formats use the default. C reports a decreasing `retry_after_ms` rounded up. Use a fresh proof for a new request and preserve any pending signed mutation. An expired countdown never grants authorization or overrides pairing expiry. Snapshots contain only codes, counts and relative durations. Keep them out of analytics.

## Portable SDK

Build with default features disabled to omit the bundled HTTP, SQLite, macOS Keychain and native ABI dependencies. Implement client::Transport and store::SealedRows. Supply a Custos KeyStore or select a desktop adapter below. Pass the storage implementations to Store::with_backend. Use app-private durable storage with atomic conditional writes and a protected per-installation key. The host must enforce provider isolation, keep credentials out of shared backups and fail closed if secure storage is unavailable. Keep protocol verification and key operations in Rust. The native UI owns selection, confirmation and cancellation.

The SDK workflow checks the Rust core from macOS for Windows and Linux x64 and ARM64, iOS device and simulator ARM64 and Android ARM64. This verifies type compatibility only. Native integration, linking, signing, UI and runtime tests are separate release gates for each target.

### Windows and Linux wrapping keys

Enable `desktop-credentials` with or without `native`. On a blocking worker, construct a `custos::KeyStore` using the platform function below, then pass `&mut keys` to `Store::with_backend(rows, origin, &mut keys)` or, with SQLite, `Store::open(path, origin, &mut keys)`. Propagate errors to the host. Each opening must use the same case-sensitive application ID (1–255 ASCII letters, digits, dots, hyphens or underscores), canonical HTTPS origin and private installation storage.

| Platform | Constructor in `tessera::store::desktop` | Host requirements |
| --- | --- | --- |
| Windows | `windows_dpapi(app, origin, directory)` | Pass an existing absolute, private, non-roaming directory with trusted parents and a restrictive user ACL. Keep it alongside the database and out of sync and shared backups. |
| Linux | `linux_secret_service(app, origin)` | Provide a trusted session bus and an unlocked default Secret Service collection with persistent, encrypted, local-only storage. The host must qualify the actual provider and its storage policy. |

The adapters protect the random local wrapping key. A versioned digest of the application, provider and random credential ID identifies a record. This separates lookups across installations and services. It is not an access boundary against other processes with the same user privileges. An internal checksum detects misfiled or damaged records. These adapters do not require hardware or fresh user presence.

Windows uses current-user DPAPI with the digest as additional entropy and UI disabled. Only the protected blob reaches the create-only file. Linux requests a DH session, searches only the default collection and creates without replacement. The label is generic and the lookup attribute contains only the digest. The SDK never requests a collection unlock. A provider may mediate creation with a prompt. Secret Service allows duplicate matches, so reads reject ambiguity. Store verifies the key before publishing its reference. A missing, locked or corrupt credential blocks reopening. Preserve the database and credential when reporting failure.

The SDK workflow checks desktop adapters and tests on both x64 and ARM64. For runtime tests, cross-build the test binary on the host with `cargo test --locked --lib --no-run --no-default-features --features desktop-credentials --target "$target"`. Run it in the matching test environment. On Windows the DPAPI fixture owns a temporary directory. On Linux the live test **locks the default collection**. Run it only inside a disposable container with an isolated home, a private `dbus-run-session` and an unlocked disposable GNOME Keyring. Inside that session run `TESSERA_DISPOSABLE_KEYRING=1 ./test --ignored isolated_keyring` in addition to the normal suite. Never point it at a personal session bus.

On 12 December 2026, the ARM64 and emulated x64 fixtures reopened synthetic sealed identities on Windows 11 and Ubuntu 24.04 with GNOME Keyring. They used in-memory sealed rows and real platform key storage. All 25 portable tests passed on each OS and architecture, including the separately invoked live Linux fixture. Physical x64 hardware remains unverified.

Implementation references for `src/store/desktop` reviewed 12 December 2026 include the Custos `KeyStore` contract at c3bd01f2, Microsoft's [CryptProtectData](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata), [CryptUnprotectData](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptunprotectdata) and [CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew), the [Secret Service specification](https://specifications.freedesktop.org/secret-service/latest/) and the [secret-service 6.0.0 blocking API](https://docs.rs/secret-service/6.0.0/secret_service/blocking/).

## Opt-in enrollment experiment

Applications must use `Invitation::parse_for(origin, scheme, link, now)`
with the same trusted scheme they supply to `desktop_link` and `join_desktop`.
For example, a host registered as `sample-app` supplies that literal even
when parsing an incoming invitation. Never infer a scheme from the link.
QUI-292, 26 December 2026, retires the implicit scheme shortcut from 44632d5.
The [existing parser fixtures](src/tests.rs) cover distinct applications,
provider mismatches, malformed data and expiry. The wire format is unchanged.

Build both peers and the isolated server with `pairing-preview`. Use a separate database and separate client directories. Preview histories contain a new signed event that older and default builds reject. The development P-256 profile and the decision to evaluate it are in the sibling protocol checkout’s `enrollment.md`. No independent approval is implied. The default library exposes unavailable stubs.

An administrator reserves and publishes a session, then displays the desktop invitation or raw QR payload locally. An empty client validates the input with its pinned provider, creates a fresh keypair and submits its signed offer. The host polls only its own reservation. Once Requested, consume the handles with `Reservation::enroll` and `Applicant::authenticate`. Drive the two interactions concurrently. A desktop code is eight ASCII digits, including leading zeroes. QR carries a distinct random 32-byte secret. Never send either to the server or persist, log or copy them to the clipboard.

Only the matched administrator can approve the exact applicant for service access (4). Approval happens after both confirmations. After a desktop confirmation mismatch, Prompt::InvalidCode asks the applicant to enter the code again. Both peers start a fresh exchange with the original digits and original expiry. A successful match ends retries. Each invitation can enroll only one device. The joining client replays the signed history from the authenticated genesis, checks the initiating administrator, the exact event and its new credentials before `accept_enrollment`. The initiating client must resume and check the returned head. Refresh after an ambiguous final write. If the joining installation loses its ephemeral keys during approval, remove the unused device before trying again. Recovery invalidates every previous installation.

### Native interaction

Check `tessera_pair_available_v1`. Use `tessera_pair_v1` with the trusted product scheme. Modes 1 and 2 create a desktop link or QR invitation. Modes 3 and 4 consume their respective bytes. On the same serialized handle, poll job status, terminal result and `tessera_pair_notice_v1`. Use a 512-byte scratch buffer and erase it after each use. C strings and byte ranges are borrowed only during the call.

| Notice | Host action |
| --- | --- |
| 1 | Show the link. Never append a code. |
| 2 | Render the raw bytes in memory. Never use a link or remote QR service. |
| 3 | Display the eight digits locally, preserving leading zeroes. |
| 4 | Ask for the code and reply once with the eight ungrouped bytes. |
| 5 | Explain service-only permission, show the device ID and return those exact bytes only after explicit approval. |
| 6 | Show that the applicant is waiting for the initiator. |
| 7 | Review the device details and reply with its exact ID after approval. |
| 8 | Clear the rejected entry and show an inline error. Ask again on the same job using reply kind 4. The displayed code and original deadline stay the same. |

For notices 4 and 8 reply with kind 4. For approval use the corresponding kind 5 or 7. On dismissal cancel and release. Clear all sensitive presentation state on backgrounding, expiry and terminal results. Poll until a terminal result and release once if retaining the job. A successful result has state `paired`. Refresh separately for membership. Cancellation drops local secrets and can leave a remote slot unavailable until its original expiry, at most 120 seconds. An already signed approval can still take effect. Never retry it automatically.

### Device details in the enrollment preview

Both endpoints may opt into the named exchange specified in the sibling tessera-protocol checkout’s enrollment.md (13 December 2026). Use an updated preview relay and a disposable preview database. The existing v1 pair still works between two legacy callers. Mixed attempts fail. There is no silent downgrade.

- Ask the user to review the local name, hardware model and platform before starting. Never use serial numbers, account identifiers, recovery data or a local nickname implicitly. Fields are nonempty UTF-8 with byte limits of 96, 80 and 24 respectively. Details are peer assertions. They do not verify hardware, prove possession or authorize a device.
- Rust uses DeviceInfo::new, Reservation::enroll_with_info and Applicant::authenticate_with_info. Implement Interaction::review to show the exact device and its description. The compatibility default delegates to the usual service-only approval. After success call Client::confirm_peer with the opaque owner receipt and Client::accept_enrollment on the guest. Client::peer_info only returns directly paired peers in a connected membership.
- Native callers use tessera_pair_v2 or TesseraJob.pairWithInfo on Android. Notice 7 replaces 5. Parse the UTF-8 JSON as `{"id":"…","info":{"name":"…","model":"…","platform":"…"}}`. Show the name, model, platform and accessible full ID. Reply once to kind 7 with only the original ID bytes after explicit approval. All other notices and lifetime rules are unchanged. Keep display metadata out of logs, telemetry and server fields.
- A verified v2 membership result may include the same optional info object on individual devices. Always support ID-only results. Details may be omitted to respect the native result size limit. Each peer stores a point-in-time description in its encrypted local record, associated with the exact device ID. This is independent of currentDeviceName. There is no roster-wide distribution, remote rename or recovery of lost labels. A lost final response may leave a valid membership without metadata. Refresh and inspect the device list before retrying.

The implementation uses the existing experimental channel, encrypted store and job API from e631394. Tests cover native approval, directional separation, transcript binding, fixed lengths and validation. The sibling qd-cloud lifecycle tests exercise both modes, reopen and revocation. No production activation or independent protocol approval is implied.

### Mobile hosts

Use the `native` and `mobile-credentials` features with a stable `TESSERA_APP_ID` and explicit `TESSERA_PROVIDER`. Keep the database in a private, non-backed-up directory. Only pass local files to the kit API. Native document-provider export, verification of the final external copy, and cleanup of temporary kit material are host responsibilities. The fixtures use synthetic local files only.

* iPhone and iPad use the CTessera header with a matching Rust static library, Security and CoreFoundation. The create-only Keychain entry uses [WhenUnlockedThisDeviceOnly](https://developer.apple.com/documentation/security/ksecattraccessiblewhenunlockedthisdeviceonly) with synchronization disabled. Use the app’s own Keychain entitlement.
* Android uses [Android Keystore](https://developer.android.com/privacy-and-security/keystore) and app-private AES-GCM wrapping under the no-backup directory. Include both classes in `native/android`, the matching `libtessera.so` and `libtessera_jobs.so`. Preserve the Java package and native method names, including TesseraKeys.record, during shrinking. Initialize TesseraKeys from the application before any jobs. Close every TesseraJob. The private [JNI bridge](https://developer.android.com/ndk/guides/jni-tips) attaches worker threads for storage calls and clears temporary buffers. The application never receives identity private keys.

### Repeatable local checks

From the sibling QD Cloud checkout run `tools/local pair-up`. This isolates preview history on 127.0.0.1:19443. Use its own public CA, `TESSERA_PROVIDER=https://identity.localhost`, `TESSERA_DEV_PAIR_LAB=1` and the preview feature. Normal loopback builds continue to use 18443.

From this checkout run `tests/apple-pair.sh` for a temporary iOS 17 simulator, or set `TESSERA_TEST_DEVICE=com.apple.CoreSimulator.SimDeviceType.iPad-10th-generation`. Run `tests/android-pair.sh` for an isolated headless Android 34 ARM64 emulator with reverse forwarding. These macOS host runners need Xcode, matching Rust targets, or the Android SDK with platform 36, build tools 36.0.0, NDK 30.0.16248370, the Android 34 Google APIs ARM64 image, JDK and command-line tools. Use `tools/local pair-stop` in QD Cloud when finished.

The 13 December 2026 fixtures exercised native registration, QR byte transfer, explicit approval, encrypted reopen, takeover, denial on both old installations and closure. The test hosts automate confirmation for synthetic records only. They do not test camera capture, file pickers, OS link routing, signed device builds or a production application. See the cloud verification report for desktop coverage.

## Native adapter

### Desktop integration builds

The C ABI requires `native` (enabled by default) and a canonical HTTPS `TESSERA_PROVIDER` at compile time. Windows and Linux additionally require `desktop-credentials` and a stable `TESSERA_APP_ID` using the Rust adapter rules above. Missing or invalid configuration reports zero capabilities. The bitmask indicates compiled support. It does not check storage availability, verify an identity or confer entitlements.

~~~sh
# Development example only. Supply the reviewed origin and permanent app ID for your host.
TESSERA_PROVIDER=https://identity.example TESSERA_APP_ID=org.example.client   cargo build --release --locked --features desktop-credentials --target "$target"
~~~

Use `include/tessera.h` and the matching library from `target/$target/release`. Windows consumers link `tessera.dll.lib` and load `tessera.dll` from the trusted application directory. Linux consumers link `libtessera.so` and must configure a trusted loader path. The Linux shared object declares its filename as its SONAME. On macOS the existing default build, Keychain service and SwiftPM `CTessera` module remain compatible. The checkout-based Swift integration uses `target/release`. Rebuild the library when changing configuration. Keep example builds out of distribution.

The host supplies a dedicated, pre-existing private directory for each application and provider. Pass an absolute UTF-8 SQLite path inside it. Windows stores DPAPI blobs beside the database. On Linux a compatible Secret Service must be available in the user's session. Keep the application ID and provider stable across upgrades. A presence check can report a saved row even if the key store is currently inaccessible. Treat a storage error as a reason to preserve the installation and investigate.

Use a separate user-selected recovery file. Activation and rotation create a new file exclusively and verify its exact contents after flushing, before committing the new recovery material. No overwrite or automatic deletion occurs. Choose a fresh destination after a failed export and keep the prior working kit until confirmation. Reads accept regular files up to 1024 bytes and reject symbolic-link leaves. Linux walks directory handles without following symlinks. Unix exports request mode 0600. Windows uses a local fixed or removable drive, rejects alternate streams and reparse points, and requires persistent ACLs for export. The file starts with a protected ACL granting access to the current process user. Some removable drives cannot satisfy this. The kit itself remains a portable bearer secret. Keep it offline in a trusted location.

### Confirmed management operations

Connected v2 responses now include `identity` and `head` as unpadded base64url. Use the pair from a single verified refresh. Discard it on a change of account, provider, lock or failure. After explicit confirmation, call `tessera_manage_v1(action, database, identity, head, device, rights)` and use the existing job API. Keep these values out of logs and analytics.

| Action | Device | Rights | Successful state |
| --- | --- | --- | --- |
| `TESSERA_REVOKE_DEVICE` | Another active device | 0 | `revoked` |
| `TESSERA_SET_PERMISSIONS` | Active device | Mask 0 through 7 | `permissionsChanged` |
| `TESSERA_CLOSE_IDENTITY` | Empty string | 0 | `closed` |

A new job reopens the existing store, refuses unresolved writes, refreshes membership and compares the confirmed identity and head before signing. A stale decision requires a fresh review. The last administrator cannot be removed. Closure is terminal and does not cancel billing. Refresh after success or an ambiguous reply. Never retry a mutation automatically. Removing another device requires a multi-device membership, which the current pairing preview cannot create.

### Verification and sources

On 12 December 2026 the native suite and release C harness passed on Windows 11 and Ubuntu 24.04 on ARM64 and emulated x64 (33 Rust tests per target including the isolated Linux keyring test where applicable). The macOS ARM64 all-features suite passed 34 Rust tests, the doctest and both consumer checks. Release harnesses used the development origin above. The Swift consumer in `tests/consumer.swift` and C consumer in `tests/abi.c` check the compiled interface. On Windows and Linux, the extended C fixture requires an explicit empty disposable directory and an isolated credential environment. It initializes SQLite and the OS key, refuses an existing kit twice across reopen and verifies that the failed activation never becomes a saved identity. Run Linux tests inside a private D-Bus session before the separate lock test. The signed relay in `src/tests/recovery.rs` checks permission changes, stale confirmation, refusal to remove the last administrator and closure. No live service, payment, second enrolled device or personal Keychain is needed.

Recovery I/O in `src/ffi/kit` follows the identity brief §13, the installed Darwin SDK `sys/fcntl.h`, [Linux openat](https://man7.org/linux/man-pages/man2/open.2.html), [Windows file security](https://learn.microsoft.com/en-us/windows/win32/fileio/file-security-and-access-rights) and [volume ACL support](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getvolumeinformationbyhandlew). Management follows the signed lifecycle extension at protocol revision 24a6119. Reviewed 12 December 2026.

### Jobs and response handling

See include/tessera.h. The host owns each returned job, polls serially from one task and releases once even after cancellation. Different jobs are independent. Cancellation is cooperative between I/O waits. Disk writes and committed requests cannot be undone. Refresh after interruptions. Caller owns and must discard response buffers immediately. Never log service response data. Only user-approved absolute file paths enter the native ABI. New kit files use exclusive creation with private permissions. A kit is a bearer secret in ASCII. Cloud-backed folders, backups and copies may expose it.

Use tessera_start_v2 with the existing poll and release functions. Command 0 is safe for local presence discovery in an explicitly configured provider. It opens an existing SQLite file read-only, checks the current provider namespace and reports only an empty or saved state. It never calls the OS key store, creates a database, resumes a change or requests a session. This hint grants no rights. An absent row or unused version-zero slot is empty. Storage errors must not unlock setup.

The configured identity SDK advertises only bit 0. Unconfigured and
service-only builds advertise zero. Registration, recovery, rotation and
refresh return membership without contacting any optional service. The
standalone ABI refuses commands 5, 6 and 8–10 before scheduling work.

For an optional extension, the embedding library defines the service protocol
and validates its responses. A Rust host can use `Client::service` with a
fixed `ServiceRequest`, including its recovery prerequisite, stage and
possible side effects. Never derive a path from external input. The SDK
keeps session credentials, expiry and denial handling. Authorization remains
with the provider. The former product-specific request enum and response
parser have moved out of the SDK.

For a composed native library only, enable `host-commands` in the embedding
crate's Tessera dependency. Supply the two start symbols and the capabilities
symbol in that crate. Delegate to `ffi::start_with_service_v1` with an optional
`ServiceV1` operation selected by trusted Rust code. Public reads use empty
paths and no local storage. Signed operations may add fields to the result
after verified membership. The application must only return validated
display data. Build the standalone SDK with the default features to export
the normal symbols. Never combine a host extension with service-only mode.

QUI-291, 26 December 2026. Based on the SDK at fc90c97. See the [native
entry points](src/ffi.rs), [client](src/client.rs), [synthetic provider](src/tests/recovery/application.rs)
and [C consumer](tests/abi.c) for the split and verification.

Command 7 in v2 verifies an existing membership. It accepts an absolute database path and empty kit path. Missing state returns empty without provisioning credentials. A saved account may open Keychain, verify membership online, persist an updated checkpoint and optionally invoke a host service. Pending signed changes return pending or pendingRecovery before any resume request. Applications must continue to use command 0 for silent local discovery. Older libraries reject command 7, so offer manual refresh in that case.

Command 3 explicitly unlocks and resumes. It can return empty, closed, recoveryRequired, pendingRecovery or pending without any membership. A saved takeover that cannot resume after denial can be retried with a kit and fresh confirmation. A conflicting takeover with a verified successor requires a new decision. Never treat an arbitrary denial as evidence of revocation. Keep both files during a pending rotation. Commands 1–4 otherwise return connected state with device, rights, generation, revision and devices (active public id and rights only), plus any configured service result. Treat an unavailable service separately from membership. Discard prior status on cancellation or failure. Membership remains single-device until the enrollment review clears.

### Private device names

After a verified refresh use the optional currentDeviceName field to display an installation-local label alongside the public device ID. The v1 rename job takes the database path, current device ID, membership revision, prior name and proposed name. For a missing label pass the empty string. The same empty string clears the label. Use at most 96 UTF-8 bytes, no surrounding whitespace, control characters, line breaks or bidi control marks. A successful job returns state renamed. On conflict or cancellation ask for a refresh. A local edit cannot attest to current server state.

The portable equivalent uses Store::rename_current_device and Client::current_device_name. Drop open clients before editing and reopen afterward. Writes require an existing verified checkpoint for this device, unchanged name and revision, and no pending mutation. The name is local display metadata. It never becomes a membership event, user identifier, system device name or cloud field. Readers accept encrypted formats 1 through 4. With no peer metadata, a nonempty local name writes format 3 and clearing it restores format 2. Direct peer details require format 4, including when the local name is empty. Older readers cannot open format 4. Keep preview stores separate. Recovery starts with a new unnamed device.

### Compatibility

Version 1 remains available. Its successful JSON has device, generation and rights plus optional host fields. No private key or raw recovery value crosses this ABI. New versions require new symbols. The native ABI supports macOS and opt-in Windows, Linux, iOS and Android builds. Rust clients may supply their own Custos adapter. Mobile, WASM and pairing are unqualified. No full multi-device claims.

## Release gates

Obtain an independent security assessment, PAKE profile approval, platform failure and cancellation coverage, rollback controls, signed package validation, dependency and license review. Before publishing, verify that no SDK artifact or credential enters a community build. See tessera-protocol for source inventory and qd-cloud for verification evidence. Synthetic test vectors follow RFC 8032 §7.1, RFC 9180 A.2.1 and independent Python cryptography, cbor2 and libsodium outputs. No third-party proprietary research.

### Local Aven Web pairing lab

The 13 December 2026 dedicated Aven Web preview uses the existing loopback pairing configuration with its own CA. Build against the CA from that stack and use separate disposable profiles. Never point another lab's stores at it. The macOS integration exposed an alias in the temporary Application Support path. The native store resolves the parent directory consistently for initial creation, status checks and subsequent opens. SQLite still refuses a symbolic link at the database file itself. See the parent-alias regression test in `src/store.rs`.

## Application protocols

Applications implement `client::ApplicationProtocol` with their own versioned
path, required device rights, byte limit and validation of the exact request bytes. Use
`Https::for_application` and `Client::exchange` with that type. The wire
protocol signs a JSON POST under /v1/ with the active device and session.
Use a dedicated application endpoint. Never accept a path from an untrusted
caller. The SDK does not interpret the application payload.

Use Existing for ordinary operations. CreateIfMissing allows explicit
device-only enrollment with deferred recovery. ResumePending can finish a
previously staged device registration without creating one or replaying the
original request. Neither mode can complete unrelated pending changes. The
synthetic counter protocol in src/tests/recovery/application.rs tests the
contract without a server or product dependency.

For a queue bound to an existing principal, capture the origin, principal,
device and revision with `Client::verified_identity::<P>()`. Check that
snapshot against the queued work before sending and before accepting a reply.
Use `Client::exchange_verified::<P>(principal, bytes)` for an operation that
returns `Existing`. This checks the principal and required rights on a live
session, applies the protocol's byte limit in both directions and sends once.
A locked session stays locked. A refused or offline transfer leaves the
session available for other operations until its normal expiry.

QUI-293, 26 December 2026. This replaces the data-transfer helper from
`f8d0413`. The opt-in [collection grant extension](src/client/collections.rs)
still provides `sync_identity`, journal keys and grant operations. The
[session fixture](src/tests/recovery/application/session.rs) exercises the
generic API without any collection or enrollment feature enabled.

A native host may wrap `ffi::start_application` with a typed job entry point.
Build with TESSERA_SERVICE_ONLY=1 to omit account entry points and reject
pairing and sync features. TESSERA_PROVIDER fixes the HTTPS identity authority.
An isolated development CA can select a loopback port with TESSERA_DEV_PORT.

For repeated operations create one `client::ApplicationSession<P, T>` per
provider and active workspace, or wrap `ffi::ApplicationJobs<P>` for native
consumers. Drop the scope on lock, switch or shutdown and discard late replies.
Each job reopens the protected store. Only a matching current device, identity,
verified checkpoint and rights can resume a cached session. Each request is
signed independently. Reuse stops at the existing session deadline or after
60 seconds idle, checked on use. A failed exchange invalidates its generation.
Neither API retries a mutation. See the [scoped session tests](src/tests/recovery/application/session.rs)
for QUI-674, 1 January 2027.

### First native application request

After the host explicitly authorizes an operation and its validated bytes select
`CreateIfMissing`, a native job with a missing database may request one anonymous
challenge during protected storage setup. The provider can observe the connection
and time even if storage fails. The request contains only `{}`. Creating a scope,
checking status and opening an existing database do not start this early request.

The job saves the pending identity before signing registration, verifies the
returned history and saves its checkpoint before sending the application request.
A cancelled job drops its challenge. An error retains the provider retry guidance.
If setup took 45 seconds or longer from challenge start, the job obtains a new
challenge before signing, leaving 15 seconds of the provider's 60-second window
for submission. Interrupted registration follows the existing recovery path.

QUI-695, 1 January 2027. Based on Tessera `0954c10`, the QD Cloud challenge
lifetime at `2b320e5` and the explicit first-use requirement. See
[the native session](src/client/application_session.rs), [registration](src/client.rs)
and [the offline fixture](src/tests/recovery/application/cold.rs). Run the
paired comparison on macOS with the native SDK and local dependencies available.

```sh
RUSTUP_TOOLCHAIN=1.96.0 cargo test --offline --locked --release --lib paired_cold_registration -- --ignored --nocapture
```

Ten pairs alternate execution order with a fresh durable SQLite database,
in-memory test credentials and a local provider that delays the challenge by
300 ms. Each sample ends after the first signed application response. There is
no network, OS credential store or user interface in this measurement.
