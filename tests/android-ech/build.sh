#!/bin/sh
set -eu
cd "$(dirname "$0")"
: "${ANDROID_JAR:?}" "${BUILD_TOOLS:?}" "${ANDROID_NDK_HOME:?}" "${CONSCRYPT_AAR:?}"
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
main=../../android/app/src/main
j=$main/java/com/example/mengling
abi=arm64-v8a
mkdir -p "$d/lib/$abi" "$d/classes"
echo "ac0f6c1b6ae6625603b8f68bb1dd5b9120115d97f2428e98679bf97c3e520551  $CONSCRYPT_AAR" | sha256sum -c -
unzip -p "$CONSCRYPT_AAR" classes.jar > "$d/conscrypt.jar"
unzip -p "$CONSCRYPT_AAR" jni/$abi/libconscrypt_jni.so > "$d/lib/$abi/libconscrypt_jni.so"
cp "$main/jniLibs/$abi/libquiche.so" "$main/jniLibs/$abi/libc++_shared.so" "$d/lib/$abi/"
"$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang" -Wall -Wextra -Wl,-z,defs -Wl,-z,max-page-size=16384 -O2 -shared -fPIC -std=c11 probe.c -L"$d/lib/$abi" -lquiche -o "$d/lib/$abi/libprobe.so"
java -m jdk.compiler/com.sun.tools.javac.Main -source 8 -target 8 -Xlint:-options -cp "$ANDROID_JAR:$d/conscrypt.jar" -d "$d/classes" ProbeActivity.java "$j/EchTrust.java" "$j/NodeFields.java"
(cd "$d/classes"; zip -qr "$d/app.jar" .)
java -cp "$BUILD_TOOLS/lib/d8.jar" com.android.tools.r8.D8 --min-api 24 --lib "$ANDROID_JAR" --output "$d" "$d/conscrypt.jar" "$d/app.jar"
"$BUILD_TOOLS/aapt2" link -I "$ANDROID_JAR" --manifest AndroidManifest.xml --min-sdk-version 24 --target-sdk-version 36 --version-code 45 --version-name 4.5 -o "$d/raw.apk"
(cd "$d"; zip -q -r raw.apk lib classes.dex)
"$BUILD_TOOLS/zipalign" -f -P 16 4 "$d/raw.apk" "$d/ready.apk"
keytool -genkeypair -keystore "$d/debug.p12" -storepass android -alias test -keyalg RSA -keysize 3072 -dname "CN=MengLing Local ECH Test" -validity 365 >/dev/null
java -jar "$BUILD_TOOLS/lib/apksigner.jar" sign --ks "$d/debug.p12" --ks-pass pass:android --out MengLing-ECH-Test-4.5.apk "$d/ready.apk"
java -jar "$BUILD_TOOLS/lib/apksigner.jar" verify --verbose MengLing-ECH-Test-4.5.apk
