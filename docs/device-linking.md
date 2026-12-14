# Code-checked device linking (single sign-on accounts)

_Code:
[`packages/core/src/device-link.ts`](../packages/core/src/device-link.ts) (protocol, tested in
`device-link.test.ts`), [`apps/web/src/server/device-link.ts`](../apps/web/src/server/device-link.ts) (relay),
`apps/web/src/app/api/me/devices/[id]/link/**`, `apps/web/src/app/api/admin/members/[id]/devices/[deviceId]/link/**`,
web UI in `components/auth/sso-complete.tsx` (new device) and `components/vault/device-approval.tsx` (approver)._

## Why

People who sign in with single sign-on have no account password or Secret Key. Each browser they use keeps the
account's symmetric key wrapped by a key that never leaves it, and a new browser gets the account key from one that
already has it (or from an administrator, through the account recovery key).

Until now the approving device encrypted the account key to **whatever public key the server returned for the
request**. A malicious or compromised server could hand out its own public key and receive the account key — every
vault the person can open. And an attacker who phished someone's identity provider could create a request and wait for
a tired "Approve" click.

## What people see

1. On the new browser, after the identity provider: **Approve this device** — "open OpenPassword on a device you're signed
   in on and choose Approve, or ask an administrator".
2. On a signed-in device: a banner (and Settings → Devices) **New sign-in request from Chrome on macOS (IP …)** →
   **Approve…** opens a dialog that shows a 6-character code, e.g. `K7P-W3X`, with "enter this code on the new device —
   never read it to anyone".
   An administrator approving with the recovery key (Admin console → People → person → Devices → Approve…) sees the same
   dialog with "read this code to Dana on a call or in person".
3. The person types the code on the new browser. If it matches, the new browser unlocks; if not, both sides say so and
   the approver shows a new code. After **3 wrong codes** the request is cancelled, the new browser is signed out (and
   told to forget it), and the person is emailed.

Closing the dialog ends the round (another device can then approve). The person is emailed whenever a device is added.

## Protocol

CPace (draft-irtf-cfrg-cpace), a balanced PAKE, on NIST P-256, with an ephemeral **ML-KEM-768** exchange
(`@noble/post-quantum`) mixed into the session key. The code is the low-entropy shared secret; the server only relays
messages.

The ML-KEM part is about recorded traffic. A future attacker who can compute P-256 discrete logs could try all 2^30
codes against a stored transcript, recover CPace's shared point and decrypt the account key. With `ss` mixed into the
session key that is not enough: they would also have to break ML-KEM-768. Authentication still rests on the code and
P-256, so an attacker able to break P-256 *during* a round could still attack that round.

```
approver A                                    server (relay)                   new device B
──────────                                    ──────────────                   ────────────
code ← 6 chars of the Secret Key alphabet (30 bits)
nonce ← 16 random bytes
sid = SHA-256(lv("OPW-LINK-SID-v2", userId, deviceId, nonce))
G   = encode_to_curve(generator_string(DSI, code, CI, sid))      RFC 9380 P256_XMD:SHA-256_SSWU_NU_
ya ← fresh ECDH scalar;  Ya = x(ya·G)
(ek, dk) ← fresh ML-KEM-768 keypair
                     ── a = {y: Ya, nonce, kem: ek} ──►  stores round n ──►  (person types the code)
                                                                    sid, G from the code, nonce
                                                                    yb ← fresh scalar; Yb = x(yb·G)
                                                                    K  = x(yb·Ya);  (ct, ss) = Encapsulate(ek)
                                                                    ISK = SHA-256(lv(DSI‖"_ISK", sid, K, ss) ‖ lv(Ya,"approver") ‖ lv(ek) ‖ lv(Yb,"device") ‖ lv(ct))
                                                                    h   = SHA-256(sid ‖ transcript)
                                                                    Tb  = HMAC(HKDF(ISK,"OPW-LINK-CONFIRM-B"), "B"‖h)
                     ◄── b = {y: Yb, confirm: Tb, kem: ct} ──
K = x(ya·Yb); ss = Decapsulate(ct, dk); ISK, h as above
check Tb  ─ mismatch → report failure (no key sent); new round with a new code
Ta = HMAC(HKDF(ISK,"OPW-LINK-CONFIRM-A"), "A"‖h)
payload = AES-256-GCM(HKDF(ISK,"OPW-LINK-ENC"), {symKey, publicKeyThumbprint}, AAD "OPW-LINK-PAYLOAD:"‖hex(h))
                     ── final = {confirm: Ta, payload} ──►  device → "approved" ──►
                                                                    check Ta ─ mismatch → drop everything, delete the request
                                                                    open payload; check the account public key's JWK
                                                                    thumbprint against the keyset the server serves
                                                                    wrap symKey with a new device key → finalize → trusted
```

`DSI = "CPaceP256_XMD:SHA-256_SSWU_NU_"`, `CI = "OpenPassword device link v2"`, `lv` is CPace's LEB128 length-value
concatenation. Scalar multiplications run in WebCrypto's native ECDH (the hashed generator is imported as an ECDH public
key and `deriveBits` returns x(k·G)); only the code-dependent generator (hash-to-curve) and the square root that turns a
received x-coordinate back into a point use BigInt arithmetic on public values. Messages are x-only because
x(k·P) = x(k·(−P)). The hash-to-curve implementation reproduces RFC 9380's test vectors (Appendix J.1.1/J.1.2). This
follows CPace's construction but is not byte-compatible with the draft's test vectors (our session id, labels and
x-only encodings).

### Server (relay) rules

`device_links` keeps one round per pending request: `round`, approver kind/user/session, `msg_a`, `msg_b`, `final`,
`failures`, `expires_at` (10 minutes).

| Route | Who | Rule |
| --- | --- | --- |
| `POST /api/me/devices` | new device | registers the request (name, IP); the session becomes the only one that can answer it |
| `POST /api/me/devices/{id}/link` | approver | a session of a **trusted** device of the same person (never the requester); one approver at a time (`409 link_busy`) |
| `POST /api/admin/members/{m}/devices/{id}/link` | owner/admin | holder of the recovery key; owners' devices only by owners; not their own devices |
| `GET /api/me/devices/{id}` | new device | the current round (`link`) |
| `PUT /api/me/devices/{id}/link` | new device | its reply, once per round |
| `GET …/link` | approver | poll for the reply |
| `POST …/link/confirm` | the same approver | stores `final`, request → `approved` |
| `POST …/link/fail` | the same approver | failures + 1; at 3 the request is deleted, its sessions end with "device removed" (wipe), the person is emailed |
| `DELETE …/link` | the same approver | ends the round without counting a failure |
| `POST /api/me/devices/{id}/finalize` | the new device's session | stores the account key wrapped by the device key; emails "device added" |
| `POST /api/me/devices/{id}/approve`, `POST /api/admin/members/{m}/devices` | — | **retired** (`410 link_required`): the unauthenticated public-key wrap |

Activity log: `device.request`, `device.link.start`, `device.link.failed`, `device.link.locked`, `device.approve`,
`device.approve_admin`, `device.link.complete`, `device.deny`, `device.remove`.

## Security argument

- **A malicious server can't get the account key.** The key is only ever sent encrypted under ISK, and the approver only
  sends it after verifying `Tb`, which requires `K` and therefore the code. CPace is a PAKE: from passive observation,
  or from running the protocol with either side, an attacker learns nothing that lets it test codes offline; each
  active attempt tests **one** guess. With 30-bit codes that's 1 in ~10⁹ per round, a round needs the person to type
  a code, and 3 failed rounds cancel the request. Replacing the server-relayed public key (the old attack) is exactly
  what the code now detects.
- **It can't make the new device accept a key it chose** (the "fake account" attack against native clients): the new
  device only accepts a payload after verifying `Ta`, which again needs the code. It also checks that the account public
  key the server serves matches the thumbprint the approver put in the encrypted payload.
- **Replays and mix-ups fail:** each round has a fresh approver nonce in the session id, and the user id and device id
  are bound in, so a message from another round, request, or person doesn't verify. The payload is AEAD-bound to the
  transcript. Reflection (sending the approver its own message) is refused.
- **Consent phishing gets harder:** clicking Approve is no longer enough — the code shown on the trusted device has to
  be typed on the new one. Someone who phished the identity provider has to convince the person to read them the code;
  the dialog says never to, and every link is emailed.
- **Bounded abuse:** at most 5 open requests per person, one approver per round, 10-minute rounds, 3 failures, IP shown
  to the approver.

Residual risks, documented: the web app's JavaScript comes from the server, so a malicious server can still serve
modified code to the *web* client (see SECURITY.md); this protocol protects native clients and the integrity of each
approval against a server that only tampers with data. Codes are short by design: their safety comes from the PAKE and
the attempt limit, not from length.

## What other clients must do

- **Desktop app** loads these web pages: it inherits the flow as is.
- **Browser extension**: does this (`apps/extension/src/background/sso.ts`), as the new device and as an approver. It
  gets its session through `/api/auth/sso/start?client=extension&challenge=…` and `POST /api/auth/sso/extension`.
- **Mobile app** (when it supports SSO): register with `POST /api/me/devices` without a public key,
  run `linkDeviceRespond` / `linkDeviceOpen` from `@openpassword/core` on the new device (show the code input) and `DeviceApproval`
  logic (`linkApproverStart` / `linkApproverFinish`, show the code) when approving; never wrap the account key to a
  server-supplied public key again.
