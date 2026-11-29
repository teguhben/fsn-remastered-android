#!/usr/bin/env bash
# FSN generic-boot APK build on Linux — a bash port of android/build_apk.ps1 -Game fsn -Nce, because
# android/build_apk.sh is the older hades/wonder layout (it looks for android/<game>/AndroidManifest.xml,
# android/<game>/java and a spirv.zip, and does not pass -DNX_NCE). This script follows the .ps1 layout:
#   manifest + java in games/fsn/, res in android/res/, lib in private/fsn/ba_nce -> APK in private/fsn/apk_nce.
# It deliberately does NOT do the P5R-only steps: no p5rimport, no libspirvharness.so (Docker), no spirv.zip,
# no ImportActivity. The APK therefore contains only libfsn.so + the minimal Launcher (pick NSP + prod.keys
# on the phone, set NX_GAME_FD/NX_KEYS, start NativeActivity) + styles. No game data, keys or dump content
# goes into it — the game is read on the phone at run time.
# Usage: android/build_fsn_apk.sh [--install]   (install needs platform-tools/adb, NOT currently installed)
# Env: ANDROID_HOME (default ~/workspace/tools/android-sdk, the SDK this VM's toolchain was installed into),
#      VULKAN_SDK (default ~/workspace/p5r-study/fsn-toolchain/vulkan-sdk, whose Include/ is a symlink to
#      the Vulkan-Headers 1.4.357 include/ dir — CMake's Android branch wants <VULKAN_SDK>/Include),
#      JAVA_HOME (default ~/workspace/tools/jdk-17.0.20.1+1), NINJA (default the downloaded ninja 1.12.1).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
game=fsn
install=0
while [ $# -gt 0 ]; do
  case "$1" in
    --install) install=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
sdk="${ANDROID_HOME:-$HOME/workspace/tools/android-sdk}"
ndk="$sdk/ndk/28.2.13676358"
bt="$sdk/build-tools/35.0.0"
jar="$sdk/platforms/android-35/android.jar"
priv="$root/private/$game"
out="$priv/apk_nce"
build="$priv/ba_nce"
host="linux-x86_64"
export VULKAN_SDK="${VULKAN_SDK:-$HOME/workspace/p5r-study/fsn-toolchain/vulkan-sdk}"
export JAVA_HOME="${JAVA_HOME:-$HOME/workspace/tools/jdk-17.0.20.1+1}"
export PATH="$JAVA_HOME/bin:${NINJA_DIR:-$HOME/workspace/p5r-study/fsn-toolchain/ninja}:$PATH"
for f in "$ndk/build/cmake/android.toolchain.cmake" "$bt/aapt2" "$bt/d8" "$bt/zipalign" "$bt/apksigner" "$jar"; do
  [ -e "$f" ] || { echo "missing: $f" >&2; exit 1; }
done
keystore="${KEYSTORE:-$HOME/workspace/tools/debug.keystore}"
[ -f "$keystore" ] || { echo "missing keystore: $keystore" >&2; exit 1; }

# v3.53: regenerate the gamepad PNGs + the embedded-PNG header from the design spec (deterministic;
# same input -> same bytes). The native side embeds the PNGs; the editor reads the same files.
python3 "$root/games/fsn/gen_overlay_png.py" || { echo "overlay PNG generation failed" >&2; exit 1; }

if [ ! -f "$build/build.ninja" ]; then
  cmake -S "$root" -B "$build" -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_TOOLCHAIN_FILE="$ndk/build/cmake/android.toolchain.cmake" \
    -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-29 -DANDROID_STL=c++_static \
    -DNX_GAME="$game" -DNX_NCE=ON
fi
cmake --build "$build" --target "$game"

rm -rf "$out"
mkdir -p "$out/lib/arm64-v8a" "$out/stage/gen" "$out/stage/classes"
"$ndk/toolchains/llvm/prebuilt/$host/bin/llvm-strip" --strip-unneeded \
  -o "$out/lib/arm64-v8a/lib$game.so" "$build/lib$game.so"

"$bt/aapt2" compile --dir "$root/android/res" -o "$out/res.zip"
"$bt/aapt2" link -o "$out/base.apk" -I "$jar" --manifest "$root/games/$game/AndroidManifest.xml" \
  --rename-manifest-package io.github.fsnrecomp.public \
  --java "$out/stage/gen" "$out/res.zip"
find "$root/games/$game/java" "$out/stage/gen" -name '*.java' > "$out/stage/sources.txt"
"$JAVA_HOME/bin/javac" -nowarn -encoding UTF-8 --release 11 -cp "$jar" -d "$out/stage/classes" @"$out/stage/sources.txt"
(cd "$out/stage/classes" && find . -name '*.class' > ../classes.txt && "$bt/d8" --release --min-api 29 --lib "$jar" --output .. @../classes.txt)
(cd "$out/stage" && zip -q -j "$out/base.apk" classes.dex)
(cd "$out" && zip -q -r -9 base.apk lib)
"$bt/zipalign" -f -p 4 "$out/base.apk" "$out/aligned.apk"
"$bt/apksigner" sign --ks "$keystore" --ks-pass pass:android --key-pass pass:android \
  --out "$out/$game.apk" "$out/aligned.apk"
"$bt/apksigner" verify "$out/$game.apk"
echo "APK: $out/$game.apk ($(du -h "$out/$game.apk" | cut -f1))"
if [ "$install" = 1 ]; then "$sdk/platform-tools/adb" install -r "$out/$game.apk"; fi
