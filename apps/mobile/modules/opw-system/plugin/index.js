const fs = require("fs");
const path = require("path");
const { AndroidConfig, IOSConfig, withAndroidManifest, withDangerousMod, withGradleProperties, withInfoPlist, withSettingsGradle, withXcodeProject } = require("expo/config-plugins");

/** Links to one-time password set-ups, from a browser, the camera app or another app (src/lib/links.ts reads them). */
const CODE_SCHEMES = ["otpauth", "otpauth-apple", "apple-otpauth", "steam"];
const LOCATION = "Show the items you saved near where you are, and add your position to an item when you ask. It isn't used for anything else.";

/** Android launcher shortcuts: the same four as the App Intents, all plain openpassword:// links. */
const SHORTCUTS = [
  ["search", "opw_shortcut_search", "openpassword://search"],
  ["login", "opw_shortcut_login", "openpassword://new?category=LOGIN"],
  ["note", "opw_shortcut_note", "openpassword://new?category=SECURE_NOTE"],
  ["generator", "opw_shortcut_generator", "openpassword://generator"],
];

const withIos = (config) => {
  config = withInfoPlist(config, (c) => {
    const p = c.modResults;
    p.NSLocationWhenInUseUsageDescription = LOCATION;
    const others = (p.CFBundleURLTypes ?? []).filter((x) => !x.CFBundleURLSchemes?.includes(CODE_SCHEMES[0]));
    p.CFBundleURLTypes = [...others, { CFBundleURLName: "One-time password", CFBundleTypeRole: "Editor", CFBundleURLSchemes: CODE_SCHEMES }];
    return c;
  });
  // Xcode finds App Intents in the app target only, so their source is copied there instead of living in the pod
  config = IOSConfig.XcodeProjectFile.withBuildSourceFile(config, {
    filePath: "OpwIntents.swift",
    contents: fs.readFileSync(path.join(__dirname, "ios/OpwIntents.swift"), "utf8"),
    overwrite: true,
  });
  // the phrases for Siri per language, next to the files Expo writes for `locales`
  return withXcodeProject(config, (c) => {
    const { platformProjectRoot, projectName } = c.modRequest;
    const phrases = JSON.parse(fs.readFileSync(path.join(__dirname, "ios/phrases.json"), "utf8"));
    for (const [lang, table] of Object.entries(phrases)) {
      const groupName = `${projectName}/Supporting/${lang}.lproj`;
      fs.mkdirSync(path.join(platformProjectRoot, groupName), { recursive: true });
      const text = Object.entries(table).map(([k, v]) => `${JSON.stringify(k)} = ${JSON.stringify(v)};\n`);
      fs.writeFileSync(path.join(platformProjectRoot, groupName, "AppShortcuts.strings"), text.join(""));
      const group = IOSConfig.XcodeUtils.ensureGroupRecursively(c.modResults, groupName);
      if (!group?.children.some(({ comment }) => comment === "AppShortcuts.strings"))
        c.modResults = IOSConfig.XcodeUtils.addResourceFileToGroup({ filepath: `${lang}.lproj/AppShortcuts.strings`, groupName, project: c.modResults, isBuildFile: true, verbose: false });
    }
    return c;
  });
};

const withAndroid = (config) => {
  config = withDangerousMod(config, [
    "android",
    (c) => {
      const pkg = c.android.package;
      const dir = path.join(c.modRequest.platformProjectRoot, "app/src/main/res/xml");
      fs.mkdirSync(dir, { recursive: true });
      const one = ([id, label, link]) => `  <shortcut android:shortcutId="${id}" android:enabled="true" android:icon="@drawable/${label}" android:shortcutShortLabel="@string/${label}">
    <intent android:action="android.intent.action.VIEW" android:targetPackage="${pkg}" android:targetClass="${pkg}.MainActivity" android:data="${link}" />
  </shortcut>
`;
      fs.writeFileSync(path.join(dir, "opw_shortcuts.xml"), `<?xml version="1.0" encoding="utf-8"?>\n<shortcuts xmlns:android="http://schemas.android.com/apk/res/android">\n${SHORTCUTS.map(one).join("")}</shortcuts>\n`);
      return c;
    },
  ]);
  return withAndroidManifest(config, (c) => {
    const activity = AndroidConfig.Manifest.getMainActivityOrThrow(c.modResults);
    const NAME = "android.app.shortcuts";
    activity["meta-data"] = [...(activity["meta-data"] ?? []).filter((m) => m.$["android:name"] !== NAME), { $: { "android:name": NAME, "android:resource": "@xml/opw_shortcuts" } }];
    const isCodes = (f) => (f.data ?? []).some((d) => d.$["android:scheme"] === CODE_SCHEMES[0]);
    activity["intent-filter"] = [
      ...(activity["intent-filter"] ?? []).filter((f) => !isCodes(f)),
      {
        action: [{ $: { "android:name": "android.intent.action.VIEW" } }],
        category: [{ $: { "android:name": "android.intent.category.DEFAULT" } }, { $: { "android:name": "android.intent.category.BROWSABLE" } }],
        data: CODE_SCHEMES.map((s) => ({ $: { "android:scheme": s } })),
      },
    ];
    return c;
  });
};

/** The Wear OS app (apps/mobile/wear) is a second APK, built and signed separately: only with OPENPASSWORD_WEAR=1. */
const withWear = (config) => {
  const on = process.env.OPENPASSWORD_WEAR === "1";
  const props = { wear: "true", package: config.android.package, versionCode: String(config.android.versionCode ?? 1), versionName: config.version ?? "0" };
  config = withGradleProperties(config, (c) => {
    c.modResults = c.modResults.filter((p) => !(p.type === "property" && p.key.startsWith("openpassword.")));
    if (on) for (const [k, value] of Object.entries(props)) c.modResults.push({ type: "property", key: `openpassword.${k}`, value });
    return c;
  });
  return withSettingsGradle(config, (c) => {
    c.modResults.contents = c.modResults.contents.replace(/\ninclude ':wear'\nproject\(':wear'\).*\n/, "");
    if (on) c.modResults.contents += "\ninclude ':wear'\nproject(':wear').projectDir = new File(rootDir, '../wear')\n";
    return c;
  });
};

/** @type {import('expo/config-plugins').ConfigPlugin} */
module.exports = (config) => withWear(withAndroid(withIos(config)));
