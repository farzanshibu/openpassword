/** OpenPassword AutoFill: the credential provider extension (passwords, passkeys, one-time codes, text to insert,
 * save / generate password requests on iOS 26.2+). Linked by @bacons/apple-targets at prebuild. */
/** @type {import('@bacons/apple-targets/app.plugin').ConfigFunction} */
module.exports = (config) => ({
  type: "credentials-provider",
  name: "OpwCredentialProvider",
  displayName: "OpenPassword",
  bundleIdentifier: ".autofill",
  deploymentTarget: "17.0",
  frameworks: ["AuthenticationServices", "LocalAuthentication", "SwiftUI", "CryptoKit"],
  colors: { $accent: { color: "#0A6CF0", darkColor: "#3B8CFF" } },
  entitlements: {
    "com.apple.security.application-groups": config.ios.entitlements["com.apple.security.application-groups"],
    // only the shared group: the extension can't read the app's own keys (e.g. the inbound key)
    "keychain-access-groups": [`$(AppIdentifierPrefix)${config.ios.bundleIdentifier}.shared`],
    "com.apple.developer.authentication-services.autofill-credential-provider": true,
  },
});
