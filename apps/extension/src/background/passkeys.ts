/**
 * Passkey requests relayed from pages. The page's origin always comes from Chrome (`sender`), never from
 * the page, and only top-level frames are served (others fall back to the browser).
 */
import {
  allFields,
  assertPasskey,
  fromB64,
  createPasskey,
  getUsername,
  isPasskeyOrigin,
  isRpIdValidForOrigin,
  newId,
  newItem,
  pickPasskeyAlgorithm,
  sha256,
  toB64,
  toB64Url,
  randomBytes,
  withHistory,
  type Field,
  type Item,
  type PasskeyData,
} from "@openpassword/core";
import { displayHost, itemMatch, websiteFor } from "../shared/match.ts";
import { isPublicSuffix, registrableDomain, rpIdAllowed } from "../shared/psl.ts";
import { relatedOriginListed } from "../shared/signin.ts";
import { ExtError, type CreateOptionsJSON, type CredentialJSON, type GetOptionsJSON, type PasskeyCreateBegin, type PasskeyGetBegin } from "../shared/messages.ts";
import { noSaveVault, senderOrigin } from "./autofill.ts";
import { S, canEdit, createItem, ensureOnline, onLock, onSync, phase, reportUsage, saveVault, updateItem } from "./session.ts";
import { t } from "@openpassword/core/i18n/index";

interface CreateRequest {
  kind: "create";
  id: string;
  tabId: number;
  frameId: number;
  origin: string;
  rpId: string;
  rpName: string;
  user: { id: string; name: string; displayName: string };
  challenge: string;
  /** COSE algorithm of the new key */
  alg: number;
  targetItemId: string | null;
  credProps: boolean;
  createdAt: number;
}

interface GetRequest {
  kind: "get";
  id: string;
  tabId: number;
  frameId: number;
  origin: string;
  rpId: string;
  challenge: string;
  allow: string[];
  createdAt: number;
}

type PkRequest = CreateRequest | GetRequest;
const REQUEST_TTL = 10 * 60_000;
const requests = new Map<string, PkRequest>();
let restored: Promise<void> | null = null;

// requests survive a service worker restart while the person looks at the dialog
function restore() {
  restored ??= chrome.storage.session.get("pkRequests").then((r) => {
    for (const q of (r.pkRequests as PkRequest[] | undefined) ?? []) if (Date.now() - q.createdAt < REQUEST_TTL) requests.set(q.id, q);
  });
  return restored;
}
const persist = () => chrome.storage.session.set({ pkRequests: [...requests.values()] });

onLock(() => requests.clear());

function stored(): { item: Item; field: Field & { passkey: PasskeyData } }[] {
  const out: { item: Item; field: Field & { passkey: PasskeyData } }[] = [];
  for (const item of Object.values(S.items)) {
    if (item.trashedAt || item.archivedAt) continue;
    for (const f of allFields(item)) if (f.type === "passkey" && f.passkey) out.push({ item, field: f as Field & { passkey: PasskeyData } });
  }
  return out;
}

// ───────────── locked-state hint: which RP IDs have passkeys ─────────────
// Salted hashes in chrome.storage.session: memory only (never on disk), kept while locked so a passkey
// sign-in can ask to unlock, gone after a browser restart or sign-out.

async function rpHash(salt: string, rpId: string) {
  return toB64(await sha256(`${salt}|${rpId.toLowerCase()}`));
}

async function updateIndex() {
  let { pkIndex } = (await chrome.storage.session.get("pkIndex")) as { pkIndex?: { salt: string; hashes: string[] } };
  const salt = pkIndex?.salt ?? toB64(randomBytes(16));
  const rpIds = [...new Set(stored().map((s) => s.field.passkey.rpId.toLowerCase()))];
  const hashes = await Promise.all(rpIds.map((r) => rpHash(salt, r)));
  if (pkIndex && pkIndex.hashes.length === hashes.length && hashes.every((h) => pkIndex!.hashes.includes(h))) return;
  pkIndex = { salt, hashes };
  await chrome.storage.session.set({ pkIndex });
}
onSync(updateIndex);

async function indexHas(rpId: string): Promise<boolean> {
  const { pkIndex } = (await chrome.storage.session.get("pkIndex")) as { pkIndex?: { salt: string; hashes: string[] } };
  return !!pkIndex && pkIndex.hashes.includes(await rpHash(pkIndex.salt, rpId));
}

// ───────────── validation ─────────────

function checkCaller(sender: chrome.runtime.MessageSender): { origin: string; tabId: number; frameId: number } | null {
  const origin = senderOrigin(sender);
  if (sender.tab?.id == null || sender.frameId !== 0 || !isPasskeyOrigin(origin)) return null;
  return { origin, tabId: sender.tab.id, frameId: sender.frameId };
}

/** answers from /.well-known/webauthn, for a few minutes */
const related = new Map<string, { at: number; list: unknown }>();

/**
 * May a page on `origin` use this RP ID? Its own host or a parent domain (core's check, and the full Public Suffix
 * List: never an RP ID like "github.io" that's shared by many sites), or an origin the RP ID's site lists as related.
 */
async function rpIdOk(rpId: string, origin: string): Promise<boolean> {
  if (isRpIdValidForOrigin(rpId, origin) && rpIdAllowed(rpId, origin)) return true;
  if (!/^(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]*$/.test(rpId) || isPublicSuffix(rpId)) return false;
  let hit = related.get(rpId);
  if (!hit || Date.now() - hit.at > 5 * 60_000) {
    let list: unknown = null;
    try {
      const r = await fetch(`https://${rpId}/.well-known/webauthn`, { credentials: "omit", referrerPolicy: "no-referrer", signal: AbortSignal.timeout(5000) });
      if (r.ok && r.url.startsWith("https:") && /^application\/json\b/i.test(r.headers.get("content-type") ?? "")) list = ((await r.json()) as { origins?: unknown } | null)?.origins;
    } catch {
      /* no list: not related */
    }
    if (related.size > 50) related.clear();
    related.set(rpId, (hit = { at: Date.now(), list }));
  }
  return relatedOriginListed(hit.list, origin, registrableDomain);
}

function takeRequest<K extends PkRequest["kind"]>(sender: chrome.runtime.MessageSender, id: string, kind: K): Extract<PkRequest, { kind: K }> {
  const q = requests.get(id);
  if (!q || q.kind !== kind || q.tabId !== sender.tab?.id || q.frameId !== sender.frameId || q.origin !== senderOrigin(sender)) {
    throw new ExtError(t("This passkey request has expired."), "NotAllowedError");
  }
  requests.delete(id);
  void persist();
  return q as Extract<PkRequest, { kind: K }>;
}

// ───────────── registration ─────────────

/** The site's existing login to store the passkey in, or null to create a new one. */
function targetLogin(origin: string, rpId: string, user: { id: string; name: string }): Item | null {
  // only logins I may edit (Edit items in their vault) can take the passkey
  const logins = Object.values(S.items).filter(
    (i) => i.category === "LOGIN" && !i.trashedAt && !i.archivedAt && canEdit(i) && (itemMatch(i, origin) || itemMatch(i, `https://${rpId}`)),
  );
  const passkeyOf = (i: Item) => allFields(i).find((f) => f.type === "passkey" && f.passkey?.rpId === rpId)?.passkey;
  const sameHandle = logins.find((i) => passkeyOf(i)?.userHandle === user.id);
  if (sameHandle) return sameHandle; // re-registering the same account replaces its passkey
  const free = logins.filter((i) => !passkeyOf(i));
  const name = user.name.toLowerCase();
  return free.find((i) => getUsername(i).toLowerCase() === name) ?? free.find((i) => !getUsername(i)) ?? free[0] ?? null;
}

export async function beginCreate(sender: chrome.runtime.MessageSender, o: CreateOptionsJSON): Promise<PasskeyCreateBegin> {
  await restore();
  const caller = checkCaller(sender);
  if (!caller || phase() === "setup" || !S.settings.passkeys) return { status: "fallback" }; // not signed in: leave passkeys to the browser
  const rpId = (o.rp.id || new URL(caller.origin).hostname).toLowerCase();
  // the browser refuses it too, with its own error
  if (!(await rpIdOk(rpId, caller.origin))) return { status: "fallback" };
  const alg = pickPasskeyAlgorithm(o.pubKeyCredParams);
  if (alg === null) return { status: "fallback" };
  if (o.authenticatorSelection?.authenticatorAttachment === "cross-platform") return { status: "fallback" };
  if (phase() !== "unlocked") return { status: "locked" };
  if (S.offline) {
    // read-only offline copy: try to reconnect once, otherwise say so (the site can fall back to another device)
    try {
      await ensureOnline();
    } catch {
      if (phase() === "unlocked") return { status: "offline", rpId, reconnect: S.reconnect };
    }
    if (phase() !== "unlocked") return { status: "locked" };
  }
  const userId = toB64Url(fromB64(o.user.id));
  const exclude = new Set((o.excludeCredentials ?? []).map((c) => c.id));
  const excluded = stored().some((s) => s.field.passkey.rpId === rpId && exclude.has(s.field.passkey.credentialId));
  const target = targetLogin(caller.origin, rpId, { id: userId, name: o.user.name });
  // nowhere to save it (no editable login for the site, no vault I can create items in): the browser handles it
  if (!target && !saveVault()) return { status: "fallback" };
  const req: CreateRequest = {
    kind: "create",
    id: newId(),
    ...caller,
    rpId,
    rpName: o.rp.name || rpId,
    user: { id: userId, name: o.user.name ?? "", displayName: o.user.displayName ?? "" },
    challenge: o.challenge,
    alg,
    targetItemId: target?.id ?? null,
    credProps: !!o.extensions?.credProps,
    createdAt: Date.now(),
  };
  if (!excluded) {
    requests.set(req.id, req);
    await persist();
  }
  return { status: "ok", requestId: req.id, rpId, rpName: req.rpName, userName: req.user.name || req.user.displayName, targetTitle: target?.title ?? null, excluded };
}

export async function confirmCreate(sender: chrome.runtime.MessageSender, requestId: string): Promise<{ credential: CredentialJSON }> {
  await restore();
  const q = takeRequest(sender, requestId, "create");
  if (phase() !== "unlocked") throw new ExtError(t("OpenPassword is locked."), "NotAllowedError");
  const c = await createPasskey({ rp: { id: q.rpId, name: q.rpName }, user: q.user, challenge: q.challenge, origin: q.origin, alg: q.alg });
  const field: Field = { id: newId(), type: "passkey", label: "passkey", value: c.passkey.userName || q.rpId, passkey: c.passkey };
  const userId = S.config.userId ?? undefined;

  // store it first: a credential the vault doesn't have must never reach the site
  if (q.targetItemId && S.items[q.targetItemId]) {
    await updateItem(q.targetItemId, (cur) => {
      const next = structuredClone(cur);
      const main = next.sections[0];
      const existing = main.fields.findIndex((f) => f.type === "passkey" && f.passkey?.rpId === q.rpId && f.passkey.userHandle === q.user.id);
      if (existing >= 0) main.fields[existing] = { ...field, id: main.fields[existing].id };
      else main.fields.push(field);
      const uf = main.fields.find((f) => f.purpose === "USERNAME");
      if (uf && !uf.value && q.user.name) uf.value = q.user.name;
      return withHistory(cur, next, userId);
    });
  } else {
    const vault = saveVault();
    if (!vault) throw new ExtError(noSaveVault().message, "NotAllowedError");
    const item = newItem("LOGIN", vault.id, userId);
    item.title = q.rpName && q.rpName !== q.rpId ? q.rpName : displayHost(q.origin);
    const uf = item.sections[0].fields.find((f) => f.purpose === "USERNAME");
    if (uf) uf.value = q.user.name;
    item.sections[0].fields.push(field);
    item.websites = [websiteFor(q.origin)];
    await createItem(item);
  }
  await updateIndex();

  const credentialId = c.passkey.credentialId;
  return {
    credential: {
      id: credentialId,
      rawId: credentialId,
      type: "public-key",
      authenticatorAttachment: "platform",
      response: {
        clientDataJSON: toB64Url(c.clientDataJSON),
        attestationObject: toB64Url(c.attestationObject),
        authenticatorData: toB64Url(c.authenticatorData),
        publicKey: toB64Url(c.publicKeySpki),
        publicKeyAlgorithm: c.publicKeyAlgorithm,
        transports: c.transports,
      },
      clientExtensionResults: q.credProps ? { credProps: { rk: true } } : {},
    },
  };
}

// ───────────── authentication ─────────────

export async function beginGet(sender: chrome.runtime.MessageSender, o: GetOptionsJSON): Promise<PasskeyGetBegin> {
  await restore();
  const caller = checkCaller(sender);
  if (!caller || !S.settings.passkeys) return { status: "fallback" };
  const rpId = (o.rpId || new URL(caller.origin).hostname).toLowerCase();
  if (!(await rpIdOk(rpId, caller.origin))) return { status: "fallback" };
  if (phase() !== "unlocked") return { status: "locked", known: await indexHas(rpId) };
  const allow = (o.allowCredentials ?? []).map((c) => c.id);
  const matches = stored().filter((s) => s.field.passkey.rpId.toLowerCase() === rpId && (!allow.length || allow.includes(s.field.passkey.credentialId)));
  if (!matches.length) return { status: "none" };
  const req: GetRequest = { kind: "get", id: newId(), ...caller, rpId, challenge: o.challenge, allow, createdAt: Date.now() };
  requests.set(req.id, req);
  await persist();
  return {
    status: "ok",
    requestId: req.id,
    rpId,
    candidates: matches.map((m) => ({
      credentialId: m.field.passkey.credentialId,
      userName: m.field.passkey.userName,
      userDisplayName: m.field.passkey.userDisplayName,
      itemTitle: m.item.title,
    })),
  };
}

export async function confirmGet(sender: chrome.runtime.MessageSender, requestId: string, credentialId: string): Promise<{ credential: CredentialJSON }> {
  await restore();
  const q = takeRequest(sender, requestId, "get");
  if (q.allow.length && !q.allow.includes(credentialId)) throw new ExtError(t("That passkey isn't allowed here."), "NotAllowedError");
  const hit = stored().find((s) => s.field.passkey.credentialId === credentialId && s.field.passkey.rpId.toLowerCase() === q.rpId);
  if (!hit) throw new ExtError(t("That passkey is no longer in your vault."), "NotAllowedError");
  const a = await assertPasskey(hit.field.passkey, { challenge: q.challenge, origin: q.origin });
  reportUsage(hit.item.id, "fill", "other");
  return {
    credential: {
      id: credentialId,
      rawId: credentialId,
      type: "public-key",
      authenticatorAttachment: "platform",
      response: {
        clientDataJSON: toB64Url(a.clientDataJSON),
        authenticatorData: toB64Url(a.authenticatorData),
        signature: toB64Url(a.signature),
        userHandle: toB64Url(a.userHandle),
      },
      clientExtensionResults: {},
    },
  };
}

export async function cancelRequest(sender: chrome.runtime.MessageSender, requestId: string) {
  await restore();
  const q = requests.get(requestId);
  if (q && q.tabId === sender.tab?.id) {
    requests.delete(requestId);
    await persist();
  }
}
