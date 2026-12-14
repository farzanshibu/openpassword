/**
 * A software security key (ES256, "none" attestation, a real signature counter) for tests and tools. It is not
 * exported from the package index: import "@openpassword/core/webauthn-soft" explicitly.
 *
 * It also does what account passkeys need: discoverable (resident) credentials with a user handle, and the PRF
 * extension (HMAC-SHA-256 with a per-credential secret, inputs domain-separated as in WebAuthn L3 §10.1.4). Set
 * `prf = false` for an authenticator without it.
 */
import { randomBytes, sha256 } from "./crypto.ts";
import { concatBytes, fromB64, toB64Url } from "./encoding.ts";
import { AUTH_FLAGS, buildAuthenticatorData, buildClientDataJSON, cborEncode, coseEc2PublicKey, ecdsaRawToDer, rpIdHash } from "./passkey.ts";
import type { AuthenticationResponseJSON, CreationOptionsJSON, RegistrationResponseJSON, RequestOptionsJSON } from "./webauthn.ts";

const EC = { name: "ECDSA", namedCurve: "P-256" } as const;

export class SoftwareSecurityKey {
  private keys = new Map<string, { privateKey: CryptoKey; rpId: string; counter: number; resident: boolean; userHandle: string; prfSecret: Uint8Array<ArrayBuffer> }>();
  /** what the next responses report; tests change these to simulate other authenticators */
  origin: string;
  flags: number = AUTH_FLAGS.UP;
  /** whether the PRF extension is supported */
  prf = true;

  constructor(origin: string) {
    this.origin = origin;
  }

  /** navigator.credentials.create() */
  async create(o: CreationOptionsJSON): Promise<RegistrationResponseJSON> {
    if (o.excludeCredentials.some((c) => this.keys.has(c.id))) throw new Error("InvalidStateError: already registered");
    const pair = (await crypto.subtle.generateKey(EC, true, ["sign", "verify"])) as CryptoKeyPair;
    const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
    const id = randomBytes(32);
    const cose = coseEc2PublicKey(fromB64(jwk.x!), fromB64(jwk.y!));
    const len = new Uint8Array([id.length >> 8, id.length & 0xff]);
    const attested = concatBytes(new Uint8Array(16), len, id, cose);
    const authData = buildAuthenticatorData(await rpIdHash(o.rp.id), this.flags | AUTH_FLAGS.AT, 0, attested);
    this.keys.set(toB64Url(id), { privateKey: pair.privateKey, rpId: o.rp.id, counter: 0, resident: o.authenticatorSelection.residentKey === "required", userHandle: toB64Url(fromB64(o.user.id)), prfSecret: randomBytes(32) });
    return {
      id: toB64Url(id),
      rawId: toB64Url(id),
      type: "public-key",
      response: {
        clientDataJSON: toB64Url(buildClientDataJSON("webauthn.create", o.challenge, this.origin)),
        attestationObject: toB64Url(cborEncode({ fmt: "none", attStmt: {}, authData })),
        transports: ["usb"],
      },
      clientExtensionResults: o.extensions?.prf ? { prf: await this.prfResults(id, o.extensions.prf.eval?.first, true) } : {},
    };
  }

  private async prfResults(id: Uint8Array, input: string | undefined, atCreation = false) {
    const cred = this.keys.get(toB64Url(id))!;
    if (!this.prf) return { enabled: false };
    if (!input) return { enabled: true };
    const salt = await sha256(concatBytes(new TextEncoder().encode("WebAuthn PRF"), new Uint8Array(1), fromB64(input)));
    const key = await crypto.subtle.importKey("raw", cred.prfSecret, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const first = toB64Url(new Uint8Array(await crypto.subtle.sign("HMAC", key, salt)));
    return { ...(atCreation ? { enabled: true } : {}), results: { first } };
  }

  /** navigator.credentials.get(); `counterStep` 0 replays the counter (a "cloned" key) */
  async get(o: RequestOptionsJSON, counterStep = 1): Promise<AuthenticationResponseJSON> {
    // an empty allow list means "any discoverable credential for this site" (the newest, as a person might pick)
    const candidates = o.allowCredentials.length ? o.allowCredentials.map((c) => [c.id, this.keys.get(c.id)] as const) : [...this.keys].filter(([, k]) => k.resident).reverse();
    const cred = candidates.find(([, k]) => k && k.rpId === o.rpId);
    if (!cred) throw new Error("NotAllowedError: no matching credential");
    const [id, k] = cred;
    k!.counter += counterStep;
    const authData = buildAuthenticatorData(await rpIdHash(k!.rpId), this.flags, k!.counter);
    const clientDataJSON = buildClientDataJSON("webauthn.get", o.challenge, this.origin);
    const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, k!.privateKey, concatBytes(authData, await sha256(clientDataJSON))));
    return {
      id,
      rawId: id,
      type: "public-key",
      response: { clientDataJSON: toB64Url(clientDataJSON), authenticatorData: toB64Url(authData), signature: toB64Url(ecdsaRawToDer(sig)), userHandle: k!.resident ? k!.userHandle : null },
      clientExtensionResults: o.extensions?.prf ? { prf: await this.prfResults(fromB64(id), o.extensions.prf.eval?.first) } : {},
    };
  }
}
