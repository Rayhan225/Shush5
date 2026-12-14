#!/usr/bin/env bash
set -euo pipefail

# Bulletproof Android APK build script for Shush
# Tested with Node.js 22+, JDK 21, Capacitor 7.6.11, Android SDK 35

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

echo "1/6 Installing web dependencies & building production bundle..."
npm install --legacy-peer-deps
npm run build

echo "2/6 Installing pinned Capacitor 7 Android toolchain..."
npm install --no-save --legacy-peer-deps \
  @capacitor/core@7.6.11 \
  @capacitor/cli@7.6.11 \
  @capacitor/android@7.6.11

echo "3/6 Generating clean native Android Gradle project..."
rm -rf android
npx cap add android

echo "4/6 Applying Shush MainActivity, manifest permissions, share targets & custom notification icon..."
mkdir -p android/app/src/main/res/drawable android/app/src/main/res/values android/app/src/main/res/xml android/app/src/main/java/app/shush/messenger
cp -f android-resources/MainActivity.java android/app/src/main/java/app/shush/messenger/MainActivity.java
cp -f android-resources/ShushKeepAliveService.java android/app/src/main/java/app/shush/messenger/ShushKeepAliveService.java
cp -f android-resources/ShushBootReceiver.java android/app/src/main/java/app/shush/messenger/ShushBootReceiver.java
cp -f android-resources/ic_stat_shush.xml android/app/src/main/res/drawable/ic_stat_shush.xml
cp -f android-resources/shush_colors.xml android/app/src/main/res/values/shush_colors.xml

cat > android/app/src/main/res/xml/file_paths.xml <<'EOF'
<?xml version="1.0" encoding="utf-8"?>
<paths xmlns:android="http://schemas.android.com/apk/res/android">
    <external-path name="my_images" path="." />
    <cache-path name="shush_cache" path="." />
    <files-path name="shush_files" path="." />
</paths>
EOF

node -e '
const fs = require("fs");
const p = "android/app/src/main/AndroidManifest.xml";
let xml = fs.readFileSync(p, "utf8");

// Ensure privacy-first allowBackup=false and cleartext blocked
if (xml.includes("android:allowBackup=")) {
  xml = xml.replace(/android:allowBackup="(true|false)"/, "android:allowBackup=\"false\"");
} else {
  xml = xml.replace("<application", "<application\n        android:allowBackup=\"false\"");
}

// Add custom notification icon & accent metadata inside <application>
const metaBlock = `
        <meta-data
            android:name="com.google.firebase.messaging.default_notification_icon"
            android:resource="@drawable/ic_stat_shush" />
        <meta-data
            android:name="com.google.firebase.messaging.default_notification_color"
            android:resource="@color/shush_notification_accent" />`;

if (!xml.includes("default_notification_icon")) {
  xml = xml.replace(/<application([^>]*)>/, `<application$1>${metaBlock}`);
}

// Add multi-app Share Target intent filters (text, images, video, audio, PDFs, and all files) + shush:// deep link
const shareAndDeepLinkFilters = `
            <intent-filter>
                <action android:name="android.intent.action.SEND" />
                <category android:name="android.intent.category.DEFAULT" />
                <data android:mimeType="text/plain" />
            </intent-filter>
            <intent-filter>
                <action android:name="android.intent.action.SEND" />
                <category android:name="android.intent.category.DEFAULT" />
                <data android:mimeType="image/*" />
            </intent-filter>
            <intent-filter>
                <action android:name="android.intent.action.SEND" />
                <category android:name="android.intent.category.DEFAULT" />
                <data android:mimeType="video/*" />
            </intent-filter>
            <intent-filter>
                <action android:name="android.intent.action.SEND" />
                <category android:name="android.intent.category.DEFAULT" />
                <data android:mimeType="audio/*" />
            </intent-filter>
            <intent-filter>
                <action android:name="android.intent.action.SEND" />
                <category android:name="android.intent.category.DEFAULT" />
                <data android:mimeType="*/*" />
            </intent-filter>
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <category android:name="android.intent.category.BROWSABLE" />
                <data android:scheme="shush" />
            </intent-filter>`;

if (!xml.includes("android.intent.action.SEND")) {
  xml = xml.replace("</activity>", `${shareAndDeepLinkFilters}\n        </activity>`);
}

if (!xml.includes("androidx.core.content.FileProvider")) {
  xml = xml.replace(
    "</application>",
    `        <provider\n            android:name="androidx.core.content.FileProvider"\n            android:authorities="\${applicationId}.fileprovider"\n            android:exported="false"\n            android:grantUriPermissions="true">\n            <meta-data\n                android:name="android.support.FILE_PROVIDER_PATHS"\n                android:resource="@xml/file_paths" />\n        </provider>\n    </application>`
  );
}

if (!xml.includes("ShushKeepAliveService")) {
  xml = xml.replace(
    "</application>",
    `        <service\n            android:name=".ShushKeepAliveService"\n            android:exported="false"\n            android:stopWithTask="false"\n            android:foregroundServiceType="dataSync" />\n        <receiver\n            android:name=".ShushBootReceiver"\n            android:enabled="true"\n            android:exported="true">\n            <intent-filter>\n                <action android:name="android.intent.action.BOOT_COMPLETED" />\n                <action android:name="android.intent.action.QUICKBOOT_POWERON" />\n            </intent-filter>\n        </receiver>\n    </application>`
  );
}

// Add required Android runtime permissions & optional hardware features cleanly without duplicates
const perms = [
  "android.permission.INTERNET",
  "android.permission.ACCESS_NETWORK_STATE",
  "android.permission.ACCESS_WIFI_STATE",
  "android.permission.CAMERA",
  "android.permission.RECORD_AUDIO",
  "android.permission.MODIFY_AUDIO_SETTINGS",
  "android.permission.ACCESS_FINE_LOCATION",
  "android.permission.ACCESS_COARSE_LOCATION",
  "android.permission.VIBRATE",
  "android.permission.USE_BIOMETRIC",
  "android.permission.USE_FINGERPRINT",
  "android.permission.POST_NOTIFICATIONS",
  "android.permission.FOREGROUND_SERVICE",
  "android.permission.FOREGROUND_SERVICE_DATA_SYNC",
  "android.permission.WAKE_LOCK",
  "android.permission.RECEIVE_BOOT_COMPLETED",
];
const toInsert = perms
  .filter((perm) => !xml.includes(perm))
  .map((perm) => `    <uses-permission android:name="${perm}" />`)
  .join("\n");

const features = `
    <uses-feature android:name="android.hardware.camera" android:required="false" />
    <uses-feature android:name="android.hardware.microphone" android:required="false" />
    <uses-feature android:name="android.hardware.location.gps" android:required="false" />
    <uses-feature android:name="android.hardware.fingerprint" android:required="false" />
    <uses-feature android:name="android.hardware.biometrics.face" android:required="false" />`;

const queriesBlock = xml.includes("<queries>")
  ? ""
  : `
    <queries>
        <intent>
            <action android:name="android.intent.action.VIEW" />
            <data android:mimeType="*/*" />
        </intent>
    </queries>`;

if (toInsert || queriesBlock) {
  xml = xml.replace(
    "</manifest>",
    `${toInsert}${xml.includes("android.hardware.camera") ? "" : features}${queriesBlock}\n</manifest>`
  );
}

fs.writeFileSync(p, xml, "utf8");
console.log("Patched AndroidManifest.xml cleanly.");

// Add AndroidX BiometricPrompt + Google Play Services Auth for native on-device Biometrics & Google Account Drive Sync
const gradlePath = "android/app/build.gradle";
let gradle = fs.readFileSync(gradlePath, "utf8");
let gradleChanged = false;
if (!gradle.includes("androidx.biometric:biometric")) {
  gradle = gradle.replace(
    /dependencies\s*\{/,
    `dependencies {\n    implementation "androidx.biometric:biometric:1.1.0"`
  );
  gradleChanged = true;
}
if (!gradle.includes("com.google.android.gms:play-services-auth")) {
  gradle = gradle.replace(
    /dependencies\s*\{/,
    `dependencies {\n    implementation "com.google.android.gms:play-services-auth:21.3.0"`
  );
  gradleChanged = true;
}
if (gradleChanged) {
  fs.writeFileSync(gradlePath, gradle, "utf8");
  console.log("Added androidx.biometric and play-services-auth to android/app/build.gradle.");
}

// Keep @JavascriptInterface & native services/receivers in release ProGuard/R8 builds
const proguardPath = "android/app/proguard-rules.pro";
const existingProguard = fs.existsSync(proguardPath) ? fs.readFileSync(proguardPath, "utf8") : "";
if (!existingProguard.includes("app.shush.messenger")) {
  const keepRules = `\n# Shush native WebView bridge & background services\n-keep class app.shush.messenger.** { *; }\n-keepclassmembers class * {\n    @android.webkit.JavascriptInterface <methods>;\n}\n`;
  fs.writeFileSync(proguardPath, existingProguard + keepRules, "utf8");
  console.log("Updated android/app/proguard-rules.pro with Shush keep rules.");
}
'

echo "5/6 Syncing web bundle & applying full-bleed Adaptive Shush App Drawer launcher icon..."
npx cap sync android

# Remove default Capacitor adaptive/legacy launcher resources to prevent any AAPT2 duplicate-resource errors
rm -f android/app/src/main/res/drawable/ic_launcher_background.xml \
      android/app/src/main/res/drawable-v24/ic_launcher_foreground.xml \
      android/app/src/main/res/drawable-v24/ic_launcher_background.xml \
      android/app/src/main/res/values/ic_launcher_background.xml \
      android/app/src/main/res/mipmap-anydpi-v26/ic_launcher.xml \
      android/app/src/main/res/mipmap-anydpi-v26/ic_launcher_round.xml

mkdir -p android/app/src/main/res/drawable android/app/src/main/res/mipmap-anydpi-v26
cp -f android-resources/ic_launcher_background.xml android/app/src/main/res/drawable/ic_launcher_background.xml
cp -f android-resources/ic_launcher.xml android/app/src/main/res/mipmap-anydpi-v26/ic_launcher.xml
cp -f android-resources/ic_launcher_round.xml android/app/src/main/res/mipmap-anydpi-v26/ic_launcher_round.xml

for DIR in mipmap-mdpi mipmap-hdpi mipmap-xhdpi mipmap-xxhdpi mipmap-xxxhdpi; do
  mkdir -p "android/app/src/main/res/${DIR}"
  rm -f "android/app/src/main/res/${DIR}/ic_launcher.webp" \
        "android/app/src/main/res/${DIR}/ic_launcher_round.webp" \
        "android/app/src/main/res/${DIR}/ic_launcher_foreground.webp" \
        "android/app/src/main/res/${DIR}/ic_launcher.png" \
        "android/app/src/main/res/${DIR}/ic_launcher_round.png" \
        "android/app/src/main/res/${DIR}/ic_launcher_foreground.png"
  cp -f "android-resources/launcher/${DIR}/ic_launcher.png" "android/app/src/main/res/${DIR}/ic_launcher.png"
  cp -f "android-resources/launcher/${DIR}/ic_launcher_round.png" "android/app/src/main/res/${DIR}/ic_launcher_round.png"
  cp -f "android-resources/launcher/${DIR}/ic_launcher_foreground.png" "android/app/src/main/res/${DIR}/ic_launcher_foreground.png"
done
echo "Applied full-bleed Adaptive Shush launcher icon cleanly across all densities."

echo "6/6 Compiling Android APK..."
cd android
chmod +x ./gradlew
./gradlew assembleDebug --no-daemon

APK_PATH="$ROOT_DIR/android/app/build/outputs/apk/debug/app-debug.apk"
echo ""
echo "APK ready: $APK_PATH"
