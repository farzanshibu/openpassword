import "server-only";
import type { AuthenticationResponseJSON, SrpProof, UserInfo } from "@openpassword/core";
import { requireProof, throttle, type Ctx } from "./auth";
import { assertDuoFinished, duoRequired } from "./duo";
import { mfaMethods, verifySecondFactor } from "./mfa";
import { one } from "./db";
import { HttpError, toUser, type UserRow } from "./http";
import { msg } from "@openpassword/core";

/**
 * Travel Mode.
 *
 * While it's on for a person, the server hides every vault that isn't marked safe for travel from all of their
 * sessions (sync, vault and item routes, the admin console's vault keys) and refuses what would bring those vaults
 * back without turning it off: account recovery (the recovery key opens every vault) and changing which vaults are
 * safe for travel. Their apps drop the hidden vaults' keys and items from memory and from offline copies at the next
 * sync, and clear the browser's HTTP cache (website logos name the sites in those vaults).
 *
 * Turning it off needs a fresh full sign-in in that very request — account password + Secret Key (an SRP proof)
 * and the two-factor code when two-factor is on — so an unlocked device, Touch ID or a browser extension session
 * isn't enough. Single sign-on accounts (no account password) need a session that signed in moments ago.
 * An owner or administrator can turn it on for someone as "managed": then only an owner or administrator other
 * than that person can turn it off.
 */

export const isTravelManaged = (u: UserRow) => !!(u as UserRow & { travel_managed?: number }).travel_managed;

/** toUser plus whether Travel Mode is managed by an administrator (schema v4). */
export const toUserWithTravel = (u: UserRow): UserInfo => ({ ...toUser(u), travelManaged: isTravelManaged(u) });

/** A single sign-on session counts as a fresh sign-in for this long. */
const SSO_FRESH_MS = 10 * 60_000;

export interface FreshSignin {
  proof?: SrpProof;
  /** two-factor code (or a recovery code) */
  otp?: string;
  /** a security key's answer to the challenge from POST /api/me/travel/webauthn */
  webauthn?: AuthenticationResponseJSON;
  /** a finished Duo prompt (from POST /api/me/duo), when the account requires Duo */
  duo?: string;
}

/** The WebAuthn challenge for turning Travel Mode off is keyed to the person, one at a time. */
export const travelChallengeKey = (userId: string) => `travel:${userId}`;

/** Throws unless the request carries a fresh full sign-in of the signed-in person (see above). */
export async function requireFreshSignin(req: Request, c: Ctx, b: FreshSignin) {
  const { user } = c;
  if (user.auth_method === "sso") {
    const s = one<{ created_at: number }>("SELECT created_at FROM sessions WHERE id = ?", c.sessionId);
    if (!s || Date.now() - s.created_at > SSO_FRESH_MS) {
      throw new HttpError(401, "reauth_required", msg("Sign out, then sign in again with single sign-on, and turn off Travel Mode right after."));
    }
    return;
  }
  // finished first, so an unfinished prompt doesn't use up the password proof
  if (duoRequired(user) && b.duo) assertDuoFinished(b.duo, user.id);
  await requireProof(user, b.proof);
  if (duoRequired(user)) {
    if (!b.duo) throw new HttpError(401, "mfa_required", msg("Confirm with Duo to turn off Travel Mode."));
    if (!(await verifySecondFactor(req, user, { duo: b.duo }, ""))) throw new HttpError(401, "mfa_invalid", msg("Duo didn't approve this. Try again."));
    return;
  }
  // Any second factor the person has counts — authenticator app, security key or a two-factor recovery code —
  // so an account protected only by security keys can still turn Travel Mode off.
  const m = mfaMethods(user);
  if (m.totp || m.securityKeys > 0) {
    throttle(`travel-otp:${user.id}`, 5, 300_000);
    if (b.webauthn) {
      if (!(await verifySecondFactor(req, user, { webauthn: b.webauthn }, travelChallengeKey(user.id)))) {
        throw new HttpError(401, "mfa_invalid", msg("That security key couldn't be verified. Try again."));
      }
      return;
    }
    const otp = String(b.otp ?? "").replace(/\s/g, "");
    if (!otp) throw new HttpError(401, "mfa_required", m.totp ? msg("Enter the code from your authenticator app.") : msg("Use your security key."));
    const used = (m.totp && (await verifySecondFactor(req, user, { code: otp }, ""))) || (await verifySecondFactor(req, user, { recoveryCode: otp }, ""));
    if (!used) throw new HttpError(401, "mfa_invalid", msg("That code isn't right."));
  }
}

/** Refuses an action that would expose vaults hidden by Travel Mode. */
export function refuseInTravelMode(user: UserRow, message: string) {
  if (user.travel_mode) throw new HttpError(409, "travel_mode", message);
}
