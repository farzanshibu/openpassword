import type { ConfigContext, ExpoConfig } from "expo/config";

/**
 * OpenPassword mobile. Identifiers can be overridden for release builds (your own bundle id / team):
 *   OPENPASSWORD_BUNDLE_ID=com.example.vault OPENPASSWORD_APPLE_TEAM_ID=ABCDE12345 npx expo prebuild --clean
 */
const BUNDLE_ID = process.env.OPENPASSWORD_BUNDLE_ID ?? "com.openpassword.mobile";
const APP_GROUP = `group.${BUNDLE_ID}`;
/**
 * iOS AutoFill needs a paid Apple Developer team. OPENPASSWORD_IOS_AUTOFILL=0 builds the app without the extension
 * and its entitlement, for a free Personal Team (docs/CODE_SIGNING.md). Anything else keeps it.
 */
const IOS_AUTOFILL = process.env.OPENPASSWORD_IOS_AUTOFILL !== "0";
/**
 * OPENPASSWORD_WATCH=1 adds the Apple Watch app (targets/watch). Off unless asked for: Xcode then needs the watchOS
 * platform, xcodebuild must run without -sdk, and there's one more identifier to sign. It comes with
 * @bacons/apple-targets, so not without AutoFill. The Wear OS app is OPENPASSWORD_WEAR=1 (modules/opw-system/plugin).
 */
const WATCH = IOS_AUTOFILL && process.env.OPENPASSWORD_WATCH === "1";
/** keychain access group shared by the app and the AutoFill extension (the prefix is the Team ID) */
const SHARED_KEYCHAIN_GROUP = `$(AppIdentifierPrefix)${BUNDLE_ID}.shared`;

export default ({ config }: ConfigContext): ExpoConfig => ({
  ...config,
  name: "OpenPassword",
  slug: "openpassword",
  version: "0.7.0",
  orientation: "portrait",
  icon: "./assets/images/icon.png",
  scheme: "openpassword",
  userInterfaceStyle: "automatic",
  // permission prompts and the app target's native strings per language (the autofill screens have their own tables:
  // targets/autofill/*.lproj and modules/opw-autofill/android/src/main/res/values-*)
  locales: Object.fromEntries(["en", "es", "fr", "de", "pt-BR", "ja", "zh-Hans"].map((l) => [l, `./locales/${l}.json`])),
  ios: {
    // Icon Composer bundle from brand/export/mobile/ios (light, dark, tinted, clear)
    icon: "./assets/OpenPassword.icon",
    bundleIdentifier: BUNDLE_ID,
    appleTeamId: process.env.OPENPASSWORD_APPLE_TEAM_ID,
    supportsTablet: true,
    infoPlist: {
      NSFaceIDUsageDescription: "Unlock OpenPassword and fill passwords with Face ID.",
      NSCameraUsageDescription: "Scan OpenPassword setup codes and the QR codes sites show for one-time passwords.",
      ITSAppUsesNonExemptEncryption: false,
      // development builds: no floating dev-menu button over the navigation bar (shake / ⌃⌘Z opens the menu)
      EXDevMenuShowFloatingActionButton: false,
    },
    entitlements: {
      "com.apple.security.application-groups": [APP_GROUP],
      "keychain-access-groups": [`$(AppIdentifierPrefix)${BUNDLE_ID}`, SHARED_KEYCHAIN_GROUP],
      ...(IOS_AUTOFILL ? { "com.apple.developer.authentication-services.autofill-credential-provider": true } : {}),
    },
  },
  android: {
    package: BUNDLE_ID,
    // must go up with every release, or phones treat a newer build as the same one (docs/CODE_SIGNING.md); 0.1.0 was 1
    versionCode: 11,
    adaptiveIcon: {
      backgroundColor: "#3A55E6",
      backgroundImage: "./assets/images/android-icon-background.png",
      foregroundImage: "./assets/images/android-icon-foreground.png",
      monochromeImage: "./assets/images/android-icon-monochrome.png",
    },
    predictiveBackGestureEnabled: false,
    permissions: ["android.permission.CAMERA", "android.permission.USE_BIOMETRIC"],
    blockedPermissions: ["android.permission.RECORD_AUDIO", "android.permission.SYSTEM_ALERT_WINDOW"],
  },
  plugins: [
    "expo-router",
    ["expo-localization", { supportedLocales: { ios: ["en", "es", "fr", "de", "pt-BR", "ja", "zh-Hans"], android: ["en", "es", "fr", "de", "pt-BR", "ja", "zh-CN"] } }],
    [
      "expo-splash-screen",
      { backgroundColor: "#3A55E6", image: "./assets/images/splash-icon.png", imageWidth: 120, dark: { backgroundColor: "#141B52", image: "./assets/images/splash-icon.png" } },
    ],
    ["expo-secure-store", { faceIDPermission: "Unlock OpenPassword and fill passwords with Face ID." }],
    ["expo-local-authentication", { faceIDPermission: "Unlock OpenPassword and fill passwords with Face ID." }],
    ["expo-camera", { cameraPermission: "Scan OpenPassword setup codes and the QR codes sites show for one-time passwords.", recordAudioAndroid: false }],
    "react-native-quick-crypto",
    "expo-sharing",
    ["expo-build-properties", { ios: { deploymentTarget: "17.0" }, android: { minSdkVersion: 28 } }],
    ...(IOS_AUTOFILL ? [["@bacons/apple-targets", { match: WATCH ? "*" : "autofill" }] as [string, { match: string }]] : []),
    "./plugins/with-release-signing.js",
    ["./modules/opw-autofill/app.plugin.js", { appGroup: APP_GROUP, sharedKeychainGroup: `${BUNDLE_ID}.shared` }],
    "./modules/opw-system/app.plugin.js",
  ],
  extra: { appGroup: APP_GROUP, sharedKeychainGroup: `${BUNDLE_ID}.shared` },
  experiments: { typedRoutes: true, reactCompiler: true },
});
