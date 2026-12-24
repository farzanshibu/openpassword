/** OpenPassword for Apple Watch: the items marked "Show on Apple Watch". Linked by @bacons/apple-targets at prebuild. */
/** @type {import('@bacons/apple-targets/app.plugin').ConfigFunction} */
module.exports = () => ({
  type: "watch",
  name: "OpwWatch",
  displayName: "OpenPassword",
  bundleIdentifier: ".watch",
  deploymentTarget: "10.0",
  icon: "../../assets/images/icon.png",
  frameworks: ["SwiftUI", "WatchConnectivity", "CryptoKit", "CoreLocation"],
  colors: { $accent: { color: "#0A6CF0", darkColor: "#6AA1FF" } },
});
