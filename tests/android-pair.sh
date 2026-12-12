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
if [[ ! -d "${ANDROID_HOME:-}/ndk" ]]; then export ANDROID_HOME="$HOME/Library/Android/sdk"; fi
ndk="$ANDROID_HOME/ndk/${NDK_VERSION:-30.0.16248370}/toolchains/llvm/prebuilt/darwin-x86_64/bin"
export CC_aarch64_linux_android="$ndk/aarch64-linux-android26-clang"
export AR_aarch64_linux_android="$ndk/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
cargo build --locked --target aarch64-linux-android --features mobile-credentials,pairing-preview
BT="$ANDROID_HOME/build-tools/36.0.0"
android="$ANDROID_HOME/platforms/android-36/android.jar"
out="$PWD/target/test-android"
mkdir -p "$out/classes" "$out/lib/arm64-v8a"
lib="$PWD/target/aarch64-linux-android/debug"
"$CC_aarch64_linux_android" -Wall -Wextra -Werror -shared -fPIC -Iinclude native/android/jobs.c -L"$lib" -ltessera -Wl,-z,max-page-size=16384 -o "$out/lib/arm64-v8a/libtessera_jobs.so"
javac --release 11 -classpath "$android" -d "$out/classes" native/android/*.java
javac --release 11 -classpath "$android:$out/classes" -d "$out/classes" tests/Fixture.java
cp "$lib/libtessera.so" "$out/lib/arm64-v8a/"
cd "$out"
cat > AndroidManifest.xml <<'EOF'
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.example.tessera.fixture">
<uses-permission android:name="android.permission.INTERNET" />
<application android:allowBackup="false" android:extractNativeLibs="true">
<activity android:name="dance.quid.tessera.Fixture" android:theme="@android:style/Theme.Translucent.NoTitleBar" android:exported="true" />
</application>
</manifest>
EOF
"$BT/aapt2" link -I "$android" --min-sdk-version 26 --target-sdk-version 34 --manifest AndroidManifest.xml -o unsigned.apk
"$BT/d8" --lib "$android" --min-api 26 --output . classes/dance/quid/tessera/*.class
zip -q unsigned.apk classes.dex lib/arm64-v8a/*.so
"$BT/zipalign" -f 4 unsigned.apk aligned.apk
if [[ ! -e fixture.jks ]]; then keytool -genkeypair -keystore fixture.jks -storepass disposable -keypass disposable -alias local -keyalg RSA -dname CN=Fixture -validity 3650; fi
"$BT/apksigner" sign --ks fixture.jks --ks-pass pass:disposable --out fixture.apk aligned.apk
export ANDROID_AVD_HOME="$out/avd"
mkdir -p "$ANDROID_AVD_HOME"
if [[ ! -e "$ANDROID_AVD_HOME/TesseraTest.ini" ]]; then
  echo no | "$ANDROID_HOME/cmdline-tools/latest/bin/avdmanager" create avd --name TesseraTest -k 'system-images;android-34;google_apis;arm64-v8a' --device pixel_6 >avd.log
fi
port=5582
serial=emulator-$port
adb="$ANDROID_HOME/platform-tools/adb"
if "$adb" devices | grep -q "$serial" || lsof -nP -iTCP:$port -sTCP:LISTEN >/dev/null; then echo 'Test port busy'; exit 1; fi
"$ANDROID_HOME/emulator/emulator" -avd TesseraTest -port "$port" -no-window -gpu swiftshader_indirect -noaudio -no-snapshot -no-boot-anim -no-metrics >emulator.log 2>&1 &
pid=$!
guest() { "$adb" -s "$serial" "$@"; }
stop_fixture() {
    if kill -0 "$pid" 2>/dev/null; then
        if guest emu avd name | tr -d '\r' | grep -qx TesseraTest; then
            guest uninstall org.example.tessera.fixture >/dev/null || true
            guest emu kill || true
        else
            kill -TERM "$pid" || true
        fi
    fi
    wait "$pid" || true
}
trap stop_fixture EXIT
for ((i=0;i<110;i++)); do
    if ! kill -0 "$pid" 2>/dev/null; then tail -7 emulator.log; exit 1; fi
    if [[ "$(guest shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" == 1 ]]; then break; fi
    sleep 1
done
guest emu avd name | tr -d '\r' | grep -x TesseraTest
guest reverse tcp:19443 tcp:19443
guest install --no-incremental fixture.apk
guest shell am start -W -n org.example.tessera.fixture/dance.quid.tessera.Fixture
for ((i=0;i<70;i++)); do
    r=$(guest logcat -d -s TesseraFixture |grep -E 'PASS|FAIL'|tail -1 || true)
    if [[ -n "$r" ]]; then guest logcat -d -s TesseraFixture | tail -12; [[ "$r" == *PASS* ]] && exit 0; exit 1; fi
    sleep 1
done
exit 1
