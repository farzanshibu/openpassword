/**
 * OpenPassword secrets as Pulumi secrets.
 *
 *   import * as opw from "@openpassword/pulumi";
 *   const dbPassword = opw.secret("opw://Production/db/password");        // pulumi.Output<string>, secret
 *
 * These are plain functions, not resources: a read by itself leaves nothing in the state. A value is stored where
 * you put it (resource inputs, stack outputs), encrypted by the stack's secrets provider. See README.md.
 */
import * as pulumi from "@pulumi/pulumi";
import { readEnvironment, readSecret, readSecrets, type ConnectOptions } from "./connect";

export { ConnectError } from "./connect";

export interface ConnectArgs {
  url?: pulumi.Input<string>;
  /** e.g. config.requireSecret("connectToken"); default: OPENPASSWORD_CONNECT_TOKEN */
  token?: pulumi.Input<string>;
  allowInsecureHttp?: boolean;
  timeoutMs?: number;
}

function read<T>(args: ConnectArgs, input: pulumi.Input<string>, fn: (input: string, o: ConnectOptions) => Promise<T>): pulumi.Output<T> {
  const { url, token, allowInsecureHttp, timeoutMs } = args;
  // secret() marks the result, so it is encrypted in state and hidden in output, and so is everything derived from it
  return pulumi.secret(pulumi.all([input, url, token]).apply(([i, u, t]) => fn(i, { url: u, token: t, allowInsecureHttp, timeoutMs }))) as pulumi.Output<T>;
}

/** The value of `opw://vault/item/[section/]field`, as a secret. */
export function secret(reference: pulumi.Input<string>, args: ConnectArgs = {}): pulumi.Output<string> {
  return read(args, reference, readSecret);
}

/** `{ name: reference }` → `{ name: value }`, read in one request, as a secret. */
export function secrets<K extends string>(references: Record<K, string>, args: ConnectArgs = {}): pulumi.Output<Record<K, string>> {
  // the input is only there to share read(): the references are passed as they are
  return read(args, "", (_, o) => readSecrets(references, o));
}

/** An environment's variables, all of them as one secret. */
export function environment(name: pulumi.Input<string>, args: ConnectArgs & { vault?: string } = {}): pulumi.Output<Record<string, string>> {
  return read(args, name, (n, o) => readEnvironment(n, { ...o, vault: args.vault }));
}
