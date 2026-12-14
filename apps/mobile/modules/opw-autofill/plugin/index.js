const { AndroidConfig, withAndroidColors, withAndroidStyles, withInfoPlist } = require("expo/config-plugins");

/** Brand blue (the web app's --accent): Android dialogs, the autofill unlock screen and switches use it. */
const ACCENT = "#0d5be9";

/** @type {import('expo/config-plugins').ConfigPlugin<{appGroup: string, sharedKeychainGroup: string}>} */
const withOpwAutofill = (config, props) => {
  config = withInfoPlist(config, (c) => {
    c.modResults.OpwAppGroup = props.appGroup;
    c.modResults.OpwSharedKeychainGroup = props.sharedKeychainGroup;
    return c;
  });
  config = withAndroidColors(config, (c) => {
    c.modResults = AndroidConfig.Colors.assignColorValue(c.modResults, { name: "colorPrimary", value: ACCENT });
    c.modResults = AndroidConfig.Colors.assignColorValue(c.modResults, { name: "colorAccent", value: ACCENT });
    return c;
  });
  config = withAndroidStyles(config, (c) => {
    c.modResults = AndroidConfig.Styles.assignStylesValue(c.modResults, {
      add: true,
      parent: AndroidConfig.Styles.getAppThemeGroup(),
      name: "colorAccent",
      value: "@color/colorAccent",
    });
    return c;
  });
  return config;
};

module.exports = withOpwAutofill;
