#!/bin/sh
# Builds the lab apps: real Capacitor and Cordova projects, compiled with the normal tool chains.
#
#   lab/build.sh            Android packages (needs Node.js 18+, JDK 17, Android SDK)
#   lab/build.sh ios        also the iOS simulator apps, packed as .ipa (needs Xcode on a Mac)
#   lab/build.sh windows    only the Cordova Windows package (needs Node.js)
#
# Capacitor 6 and cordova-android 14 are the defaults (both build with JDK 17). Set CAPACITOR_VERSION=7 with JDK 21.
# Results land in lab/out/. Nothing here is installed on a device; the tool only reads the files.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work="$here/build"; out="$here/out"
: "${ANDROID_HOME:=$HOME/Library/Android/sdk}"; export ANDROID_HOME
CAP=${CAPACITOR_VERSION:-6}; CDV_ANDROID=${CORDOVA_ANDROID_VERSION:-14}
mkdir -p "$work" "$out"

capacitor() {   # name, gradle task, built file
  name=$1; dir="$work/capacitor-$name"
  rm -rf "$dir"; mkdir -p "$dir"; cp -R "$here/$name/web" "$here/$name/capacitor.config.json" "$dir/"
  ( cd "$dir"
    npm init -y >/dev/null
    npm install --no-audit --no-fund "@capacitor/core@$CAP" "@capacitor/cli@$CAP" "@capacitor/android@$CAP" \
        "@capacitor/ios@$CAP" "@capacitor/filesystem@$CAP" "@capacitor/browser@$CAP" >/dev/null
    npx cap add android >/dev/null
    if [ "$name" = careful ]; then
      sed -i.bak 's/android:allowBackup="true"/android:allowBackup="false"/' android/app/src/main/AndroidManifest.xml
    fi
    npx cap sync android >/dev/null
    ( cd android && ./gradlew -q "$2" )
    cp "android/app/build/outputs/apk/$3" "$out/capacitor-$name.apk"
    if [ "${IOS:-}" = 1 ]; then
      npx cap add ios >/dev/null && npx cap sync ios >/dev/null
      xcodebuild -quiet -workspace ios/App/App.xcworkspace -scheme App -sdk iphonesimulator -configuration Debug \
          -derivedDataPath "$dir/dd" CODE_SIGNING_ALLOWED=NO IPHONEOS_DEPLOYMENT_TARGET=15.0 build
      rm -rf "$dir/ipa"; mkdir -p "$dir/ipa/Payload"
      cp -R "$dir/dd/Build/Products/Debug-iphonesimulator/App.app" "$dir/ipa/Payload/"
      ( cd "$dir/ipa" && rm -f "$out/capacitor-$name.ipa" && zip -qr "$out/capacitor-$name.ipa" Payload )
    fi
  )
}

cordova() {     # builds lab/cordova-weak with cordova-android
  dir="$work/cordova-weak"
  rm -rf "$dir"; mkdir -p "$dir"; cp -R "$here/cordova-weak/." "$dir/"
  gradle_bin=$(ls -d "$HOME"/.gradle/wrapper/dists/gradle-*/*/gradle-*/bin 2>/dev/null | sort | tail -1)
  ( cd "$dir"
    PATH="$gradle_bin:$PATH"; export PATH
    npm init -y >/dev/null
    npm install --no-audit --no-fund cordova "cordova-android@$CDV_ANDROID" >/dev/null
    npx cordova telemetry off >/dev/null 2>&1 || true
    npx cordova platform add "android@$CDV_ANDROID" >/dev/null
    npx cordova build android --debug >/dev/null
    cp platforms/android/app/build/outputs/apk/debug/app-debug.apk "$out/cordova-weak.apk"
  )
}

cordova_windows() {   # prepares lab/cordova-weak with cordova-windows and packs the result as an .appx
  dir="$work/cordova-win"
  rm -rf "$dir"; mkdir -p "$dir"; cp -R "$here/cordova-weak/." "$dir/"
  ( cd "$dir"
    npm init -y >/dev/null
    npm install --no-audit --no-fund cordova >/dev/null
    npx cordova telemetry off >/dev/null 2>&1 || true
    npx cordova platform add cordova-windows@7.0.1 >/dev/null
    npx cordova prepare >/dev/null 2>&1 || true
    # A Windows JavaScript app is not compiled: the package is these files plus a block map and a signature,
    # which need Windows tools. The lab package is the same files, unsigned.
    python3 - "$dir/platforms/cordova-windows" "$out/cordova-weak.appx" <<'PY'
import os, sys, zipfile
src, dest = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as package:
    package.write(os.path.join(src, "package.windows10.appxmanifest"), "AppxManifest.xml")
    package.write(os.path.join(src, "config.xml"), "config.xml")
    for folder in ("www", "images"):
        for base, _, files in os.walk(os.path.join(src, folder)):
            for name in files:
                full = os.path.join(base, name)
                package.write(full, os.path.relpath(full, src).replace(os.sep, "/"))
PY
  )
}

if [ "${1:-}" = windows ]; then cordova_windows; ls -l "$out"; exit 0; fi
[ "${1:-}" = ios ] && IOS=1
capacitor weak assembleDebug debug/app-debug.apk
capacitor careful assembleRelease release/app-release-unsigned.apk
cordova
ls -l "$out"
