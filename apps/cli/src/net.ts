/** API client with timeouts, and the "server can't be reached" test shared with the extension's logic. */
import { newApi as sdkNewApi, toOpenPasswordError } from "@openpassword/sdk/net";
import os from "node:os";
import { CliError, toCliError } from "./errors.ts";
import { VERSION } from "./version.ts";

export { NetworkError, unreachable } from "@openpassword/sdk/net";

export const newApi = (baseUrl: string, token: string | null = null) => sdkNewApi(baseUrl, token, { userAgent: `opw-cli/${VERSION} (${process.platform}; ${process.arch})` });

export function deviceName(service = false): string {
  const os_ = process.platform === "darwin" ? "macOS" : process.platform === "win32" ? "Windows" : process.platform === "linux" ? "Linux" : process.platform;
  return `OpenPassword CLI${service ? " (service account)" : ""} – ${os.hostname()} (${os_})`;
}

/** Turns API and network errors into CLI errors with the right exit code. Never includes secrets. */
export function apiFailure(e: unknown, server: string): CliError {
  return toCliError(e) ?? toCliError(toOpenPasswordError(e, server))!;
}
