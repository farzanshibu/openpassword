// Android release builds come out unsigned. The template signs them with the debug key, which every developer has;
// the release key is applied afterwards by scripts/signing/sign-android.sh (docs/CODE_SIGNING.md).
const { withAppBuildGradle } = require("expo/config-plugins");

const MARK = "// OpenPassword: release builds are never signed with the debug key (docs/CODE_SIGNING.md)";
const RELEASE_DEBUG_SIGNING = /(buildTypes\s*\{[\s\S]*?\brelease\s*\{[\s\S]*?\n)([ \t]*)signingConfig signingConfigs\.debug/;

module.exports = (config) =>
  withAppBuildGradle(config, (c) => {
    const gradle = c.modResults.contents;
    if (gradle.includes(MARK)) return c;
    if (!RELEASE_DEBUG_SIGNING.test(gradle)) throw new Error("with-release-signing: the release signing line isn't where it was; check android/app/build.gradle");
    c.modResults.contents = gradle.replace(RELEASE_DEBUG_SIGNING, `$1$2${MARK}`);
    return c;
  });
