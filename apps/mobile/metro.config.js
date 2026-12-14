// Metro config for the standalone mobile package.
//
// apps/mobile is deliberately NOT an npm workspace of the repo root: React Native's dependencies (and its React
// version) must never mix with the web app's. So:
//  - packages/core is consumed straight from source via watchFolders + an alias for "@openpassword/core";
//  - module resolution never walks up into the repo root's node_modules (disableHierarchicalLookup), so every
//    package — including anything packages/core might import — comes from apps/mobile/node_modules.
const path = require("path");
const { getDefaultConfig } = require("expo/metro-config");

const projectRoot = __dirname;
const coreRoot = path.resolve(projectRoot, "../../packages/core");

const config = getDefaultConfig(projectRoot);

config.watchFolders = [...(config.watchFolders ?? []), coreRoot];
config.resolver.nodeModulesPaths = [path.resolve(projectRoot, "node_modules")];
config.resolver.disableHierarchicalLookup = true;
config.resolver.extraNodeModules = {
  ...(config.resolver.extraNodeModules ?? {}),
  "@openpassword/core": path.join(coreRoot, "src"),
};

const upstream = config.resolver.resolveRequest;
config.resolver.resolveRequest = (context, moduleName, platform) => {
  if (moduleName === "@openpassword/core") {
    return { type: "sourceFile", filePath: path.join(coreRoot, "src/index.ts") };
  }
  if (moduleName.startsWith("@openpassword/core/locales/")) {
    return { type: "sourceFile", filePath: path.join(coreRoot, "src/i18n/locales", moduleName.slice("@openpassword/core/locales/".length)) };
  }
  if (moduleName.startsWith("@openpassword/core/")) {
    return { type: "sourceFile", filePath: path.join(coreRoot, "src", moduleName.slice("@openpassword/core/".length) + ".ts") };
  }
  return (upstream ?? context.resolveRequest)(context, moduleName, platform);
};

module.exports = config;
