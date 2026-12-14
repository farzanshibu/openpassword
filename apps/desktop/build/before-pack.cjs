/**
 * electron-builder beforePack: the project page recorded in the packages (the .deb's "Homepage:") comes from
 * OPENPASSWORD_HOMEPAGE at package time. Unset, the packages name no page at all (the .deb has an empty field).
 */
exports.default = async function beforePack(context) {
  const url = process.env.OPENPASSWORD_HOMEPAGE?.trim();
  if (url && !/^https?:\/\/[^\s]+$/.test(url)) throw new Error(`OPENPASSWORD_HOMEPAGE must be an http(s) URL (got "${url}")`);
  const { info } = context.packager;
  // On Linux "" rather than nothing: the .deb target refuses a package without the field; dpkg accepts an empty one.
  const homepage = url || info.metadata.homepage || (context.electronPlatformName === "linux" ? "" : undefined);
  if (homepage === undefined) return;
  info.metadata.homepage = homepage;
  if (info.devMetadata) info.devMetadata.homepage = homepage;
};
