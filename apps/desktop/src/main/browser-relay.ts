/**
 * Linux: the app's own program as the relay a browser starts (see relayScript): it joins the browser's pipes to the
 * running app's socket and does nothing else — no windows, no profile, no single-instance lock.
 */
import net from "node:net";
import { app } from "electron";
import { RELAY_FLAG } from "../shared/browser-bridge.ts";

export const relayArgument = (): string | null => {
  const i = process.argv.indexOf(RELAY_FLAG);
  return i > 0 ? (process.argv[i + 1] ?? null) : null;
};

export function runBrowserRelay(socketPath: string) {
  app.dock?.hide();
  app.on("window-all-closed", () => {});
  const socket = net.connect(socketPath);
  const quit = () => app.exit(0);
  socket.on("error", quit);
  socket.on("close", quit);
  process.stdout.on("error", quit);
  process.stdin.on("end", quit);
  process.stdin.on("error", quit);
  process.stdin.pipe(socket);
  socket.pipe(process.stdout);
}
