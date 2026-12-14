// Lets Node's test runner resolve "@openpassword/core" the way Metro does (straight to packages/core/src).
import { register } from "node:module";
register("data:text/javascript," + encodeURIComponent(`
const CORE = ${JSON.stringify(new URL("../../../packages/core/src/", import.meta.url).href)};
export async function resolve(spec, ctx, next) {
  if (spec === "@openpassword/core") return { url: CORE + "index.ts", shortCircuit: true };
  if (spec.startsWith("@openpassword/core/")) return { url: CORE + spec.slice("@openpassword/core/".length) + ".ts", shortCircuit: true };
  if (spec.startsWith(".") && !/\\.[a-z]+$/i.test(spec) && ctx.parentURL?.includes("/apps/mobile/src/")) return next(spec + ".ts", ctx);
  return next(spec, ctx);
}`));
