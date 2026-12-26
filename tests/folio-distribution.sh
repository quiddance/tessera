#!/bin/bash
# Synthetic origins only. No network requests or credentials are required.
set -euo pipefail
cd "$(dirname "$0")/.."
export AVEN_FOLIO_DISTRIBUTION=1
export TESSERA_PROVIDER=https://owner.folio.example
export AVEN_FOLIO_VIEWER_ORIGIN=https://read.folio.example
build=(cargo build --locked --release --target-dir target/folio)
"${build[@]}"
cc -Iinclude tests/folio-distribution.c -Ltarget/folio/release -ltessera -o target/folio/consumer
target/folio/consumer
reject() {
    local log=target/folio/rejection.log
    local reason="$1"
    shift
    if "$@" >"$log" 2>&1 || ! grep -Fq "$reason" "$log"; then
        cat "$log"
        exit 1
    fi
}
reject "Missing viewer origin" env -u AVEN_FOLIO_VIEWER_ORIGIN "${build[@]}"
reject "Missing owner origin" env -u TESSERA_PROVIDER "${build[@]}"
reject "Expected separate HTTPS" env AVEN_FOLIO_VIEWER_ORIGIN="$TESSERA_PROVIDER" "${build[@]}"
reject "Expected separate HTTPS" env TESSERA_PROVIDER=https://identity.localhost "${build[@]}"
reject "incompatible" env TESSERA_DEV_CA=/unused "${build[@]}"
reject "incompatible" "${build[@]}" --features sync-preview
reject "incompatible" "${build[@]}" --features pairing-preview
