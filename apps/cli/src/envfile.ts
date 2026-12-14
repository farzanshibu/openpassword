/** .env files for `opw run --env-file` and `opw environment`; the format is in core (environments.ts). */
import { DotenvError, parseDotenv } from "@openpassword/core";
import { usageError } from "./errors.ts";

export function parseEnvFile(text: string, name = ".env"): Record<string, string> {
  try {
    return parseDotenv(text);
  } catch (e) {
    if (e instanceof DotenvError) throw usageError(`${name}:${e.line}: ${e.message}`);
    throw e;
  }
}
