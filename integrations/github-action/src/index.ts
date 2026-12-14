/** Entry point of the action (bundled to dist/index.mjs by build.mjs). */
import { run } from "./main.ts";

// exitCode rather than exit(): the last workflow commands must reach the runner
process.exitCode = await run(process.env);
