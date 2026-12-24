import { handleLink } from "@/lib/open-link";

/** Links OpenPassword acts on itself wait for the unlock; the rest (openpassword://setup…) go to the router. */
export function redirectSystemPath({ path, initial }: { path: string; initial: boolean }): string | null {
  return handleLink(path) ? (initial ? "/" : null) : path;
}
