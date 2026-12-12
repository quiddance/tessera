#!/bin/bash
# Simulator/emulator-only, synthetic identities. No personal profile or system CA.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
../qd-cloud/tools/local pair-status >/dev/null
export TESSERA_APP_ID=org.example.tessera.fixture TESSERA_PROVIDER=https://identity.localhost
export TESSERA_DEV_CA="$PWD/../qd-cloud/.local/identity/pairing/ca.pem" TESSERA_DEV_PAIR_LAB=1
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
unset CPPFLAGS LDFLAGS
cargo build --locked --target aarch64-apple-ios-sim --features mobile-credentials,pairing-preview
app=target/IdentityFixture.app
mkdir -p "$app"
cat > "$app/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>org.example.tessera.fixture</string>
<key>CFBundleName</key><string>IdentityFixture</string>
<key>CFBundleExecutable</key><string>IdentityFixture</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>1</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>MinimumOSVersion</key><string>17.0</string>
<key>UIDeviceFamily</key><array><integer>1</integer><integer>2</integer></array>
</dict></plist>
EOF
cat > target/fixture.plist <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>application-identifier</key><string>EXAMPLE000.org.example.tessera.fixture</string>
<key>keychain-access-groups</key><array><string>EXAMPLE000.org.example.tessera.fixture</string></array>
</dict></plist>
EOF
xcrun --sdk iphonesimulator swiftc -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __entitlements -Xlinker "$PWD/target/fixture.plist" -sdk "$(xcrun --sdk iphonesimulator --show-sdk-path)" -target arm64-apple-ios17.0-simulator -I include tests/apple_pair.swift target/aarch64-apple-ios-sim/debug/libtessera.a -framework Security -framework SystemConfiguration -framework Foundation -o "$app/IdentityFixture" 2>target/sim-build.log || { tail -20 target/sim-build.log; exit 1; }
codesign -s - --force "$app"
device=$(xcrun simctl create Tessera-Disposable "${TESSERA_TEST_DEVICE:-com.apple.CoreSimulator.SimDeviceType.iPhone-15}" com.apple.CoreSimulator.SimRuntime.iOS-17-0)
trap 'xcrun simctl shutdown "$device" || true; xcrun simctl delete "$device"' EXIT
xcrun simctl boot "$device"
xcrun simctl bootstatus "$device" >target/sim-boot.log
xcrun simctl install "$device" "$app"
sleep 3
xcrun simctl launch --console "$device" org.example.tessera.fixture >target/sim-check.log 2>&1
grep -E 'PASS |Fatal error|failed|error:' target/sim-check.log | cut -c1-150|head -8
grep -q '^PASS' target/sim-check.log
