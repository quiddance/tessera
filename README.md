# Tessera

Private headless Rust SDK. Development only. Implements the signed single-device subset of the Tessera draft. No authorized production endpoint or public distribution.

Check out sibling `custos` (c3bd01f2). Use Rust 1.96. The SDK has no browser or UI dependency. The server links only the wire crate. The test vector in tests/fixtures is a byte-for-byte snapshot from tessera-protocol 24a6119. Compare against the independently reproduced output before updating it. No cross-repository credential is required for the SDK.

~~~sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
TESSERA_PROVIDER=https://identity.example cargo build --locked --release
cc -Iinclude tests/abi.c -Ltarget/release -ltessera -o target/abi
target/abi
~~~

The example domain is deliberately non-operational. Supply a reviewed explicit HTTPS origin at compile time. Unset or invalid origin disables the native provider. Deployment uses platform TLS trust with no redirects. Use Https by default. Alternate Transport implementations must enforce equivalent TLS, canonical origin, redirect, timeout, body limit and error semantics, without logging headers or bodies.

## Lifecycle

Call only following an explicit service selection. Use one Store per app and canonical provider under a private directory. Pass an OS-protected, create-only custos::KeyStore. Rust clients open Client with the same origin. Prepare an activation Draft, export to an offline file and verify exact readback via commit_draft before resume. Rotation uses replacement then rotate with the new readback. Keep both files until confirmation. To take over on a new device, parse Kit locally, explain the impact, and explicitly request recover_and_revoke_all. Never store a kit in the app database. Never send it over HTTP. Lost device and kit means permanent loss.

The macOS keychain wrapper protects a random local wrapping key. Each save uses fresh 32-byte HKDF salt and 24-byte nonce, with origin namespace and revision authenticated. Identity secrets live inside an XChaCha20-Poly1305 SQLite ciphertext. Writes use revision CAS. This is software key custody. It does not claim Secure Enclave signing, protection from a compromised host, or detection of whole-database rollback. Back up the kit separately. Errors preserve existing data. A failed first save may leave an orphaned credential. No automatic key deletion or plaintext fallback.

The shared client uses the lifecycle extension of the V1 draft. Call resume after reopening, interruption or session refusal. The client proves its encrypted checkpoint, verifies ordered pages of up to 64 records and proves its updated head before accepting a session. Old encrypted rows retain the original pin and migrate after verified replay. Changes are persisted before submission. Verify inclusion before reporting success. A competing change returns Conflict and requires a new user decision. If a takeover loses, RecoveryRequired allows a new explicit recovery for the same identity. Never loop on Conflict. For an interrupted takeover try resume first, then request the active kit again if necessary. Rotate after successful takeover.

set_permissions updates a device’s rights. close_identity requires the exact identity identifier after user confirmation. A confirmed close leaves a local tombstone. It neither cancels billing nor erases local data. lock clears the live session and membership view. Drop the client to release the store. The local checkpoint includes previously used identifiers. The encrypted row budget is 8 MiB. A single history or refresh pass has a 120-second work budget checked between pages. Oversized, incomplete and throttled work can prevent progress and never authorizes a fallback. Isolated clients cannot detect all server forks or establish global freshness without witnesses.

## Portable SDK

Build with default features disabled to omit the bundled HTTP, SQLite, macOS Keychain and native ABI dependencies. Implement client::Transport, store::SealedRows and custos::KeyStore. Pass the storage implementations to Store::with_backend. Use app-private durable storage with atomic conditional writes and a protected per-installation key. The host must enforce provider isolation, keep credentials out of shared backups and fail closed if secure storage is unavailable. Keep protocol verification and key operations in Rust. The native UI owns selection, confirmation and cancellation.

The SDK workflow checks the Rust core from macOS for Windows and Linux x64 and ARM64, iOS device and simulator ARM64 and Android ARM64. This verifies type compatibility only. OS credential integration, linking, signing, UI and runtime tests are separate release gates for each target.

## Development pairing reservations

Protocol 24a6119 defines an optional first step for desktop and mobile clients. Build the SDK and isolated test server with the pairing-preview feature. Normal builds and the C ABI provide no enrollment flow. Run cargo test --locked --all-features and cargo test --locked --no-default-features --features pairing-preview.

After explicit action by a connected administrator, reserve_pairing returns an in-memory attempt. Call refresh to publish, then present desktop_link using a trusted application scheme or render qr_payload directly using an in-app renderer. Keep QR bytes out of files, clipboard, URLs, logs and analytics. An empty client calls join_desktop or join_mobile then submit. The initiator refreshes explicitly to inspect progress. Offline errors permit retries with the same handle. Poll progress to observe timeout and discard handles and display buffers on expiry, shutdown, failure or cancellation. Local cancellation of the applicant does not free the remote slot. The initiator can cancel or wait for expiry. A restart always requires a fresh attempt.

Requested means an untrusted proposal has arrived. It is the last reachable nonterminal state until the PAKE review in tessera-protocol/extensions.md clears. No code or approval screen is available. Neither installation receives credentials or membership from a reservation. A leaked link permits denial of service by reserving the slot. No external delivery service is needed.

## Native adapter

See include/tessera.h. The host owns each returned job, polls serially from one task and releases once even after cancellation. Different jobs are independent. Cancellation is cooperative between I/O waits. Disk writes and committed requests cannot be undone. Refresh after interruptions. Caller owns and must discard response buffers immediately. Never log returned portal or Checkout URLs. Only user-approved absolute file paths enter the native ABI. New kit files use exclusive creation with private permissions. A kit is a bearer secret in ASCII. Cloud-backed folders, backups and copies may expose it.

Successful JSON has device, generation and rights plus either capability and active, unavailable, or url. No private key or raw recovery value crosses this ABI. New versions require new symbols. The macOS ABI is implemented. Windows and Linux currently advertise zero until their secure credential and file adapters are qualified. Rust clients may supply their own Custos adapter. Mobile, WASM and pairing are unqualified. No full multi-device claims.

## Release gates

Obtain an independent security assessment, PAKE profile approval, platform failure and cancellation coverage, rollback controls, signed package validation, dependency and license review. Before publishing, verify that no SDK artifact or credential enters a community build. See tessera-protocol for source inventory and qd-cloud for verification evidence. Synthetic test vectors follow RFC 8032 §7.1, RFC 9180 A.2.1 and independent Python cryptography, cbor2 and libsodium outputs. No third-party proprietary research.
