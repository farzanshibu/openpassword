declare const __OPENPASSWORD_VERSION__: string | undefined;

/** Replaced at build time (build.mjs); "dev" when running from source. */
export const VERSION: string = typeof __OPENPASSWORD_VERSION__ === "string" ? __OPENPASSWORD_VERSION__ : "0.1.0-dev";
