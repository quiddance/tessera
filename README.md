# Tessera

Private headless Rust SDK. Development only. Implements the signed single-device subset of the Tessera draft. No authorized production endpoint or public distribution.

Check out sibling `custos` (c3bd01f2). Use Rust 1.96. The SDK has no browser or UI dependency. The server links only the wire crate. The test vector in tests/fixtures is a byte-for-byte snapshot from tessera-protocol 32fc0541. Compare against the independently reproduced output before updating it. No cross-repository credential is required for the SDK.

~~~sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
TESSERA_PROVIDER=https://identity.example cargo build --locked --release
cc -Iinclude tests/abi.c -Ltarget/release -ltessera -o target/abi
target/abi
~~~

The example domain is deliberately non-operational. Supply a reviewed explicit HTTPS origin at compile time. Unset or invalid origin disables the native provider. Deployment uses platform TLS trust with no redirects. The optional Rust Transport interface is a trusted dependency for in-process integration tests. Use Https for networked implementations.

## Lifecycle

Call only following an explicit service selection. Use one Store per app and canonical provider under a private directory. Pass an OS-protected, create-only custos::KeyStore. Rust clients open Client with the same origin. Prepare an activation Draft, export to an offline file and verify exact readback via commit_draft before resume. Rotation uses replacement then rotate with the new readback. Keep both files until confirmation. To take over on a new device, parse Kit locally, explain the impact, and explicitly request recover_and_revoke_all. Never store a kit in the app database. Never send it over HTTP. Lost device and kit means permanent loss.

The macOS keychain wrapper protects a random local wrapping key. Each save uses fresh 32-byte HKDF salt and 24-byte nonce, with origin namespace and revision authenticated. Identity secrets live inside an XChaCha20-Poly1305 SQLite ciphertext. Writes use revision CAS. This is software key custody. It does not claim Secure Enclave signing, protection from a compromised host, or detection of whole-database rollback. Back up the kit separately. Errors preserve existing data. A failed first save may leave an orphaned credential. No automatic key deletion or plaintext fallback.

## Native adapter

See include/tessera.h. The host owns each returned job, polls serially from one task and releases once even after cancellation. Different jobs are independent. Cancellation is cooperative between I/O waits. Disk writes and committed requests cannot be undone. Refresh after interruptions. Caller owns and must discard response buffers immediately. Never log returned portal or Checkout URLs. Only user-approved absolute file paths enter the native ABI. New kit files use exclusive creation with private permissions. A kit is a bearer secret in ASCII. Cloud-backed folders, backups and copies may expose it.

Successful JSON has device, generation and rights plus either capability and active, unavailable, or url. No private key or raw recovery value crosses this ABI. New versions require new symbols. The macOS ABI is implemented. Windows and Linux currently advertise zero until their secure credential and file adapters are qualified. Rust clients may supply their own Custos adapter. Mobile, WASM and pairing are unqualified. No full multi-device claims.

## Release gates

Obtain an independent security assessment, PAKE profile approval, platform failure and cancellation coverage, rollback controls, signed package validation, dependency and license review. Before publishing, verify that no SDK artifact or credential enters a community build. See tessera-protocol for source inventory and qd-cloud for verification evidence. Synthetic test vectors follow RFC 8032 §7.1, RFC 9180 A.2.1 and independent Python cryptography, cbor2 and libsodium outputs. No third-party proprietary research.
