# Web app changes the desktop app needs (for the web app's owners)

The desktop app ships everything on its side; these additions to `apps/web` turn on the parts that need the vault
page. They're additive and invisible in a normal browser (all of it runs only when `desktopBridge()` exists).

## 1. `apps/web/src/lib/desktop.ts`

```ts
// DesktopRequest: add
  | { type: "ssh-keys" }
  | { type: "ssh-private-key"; itemId: string }

// QuickAccessItem: add
  signIn?: { provider: string; name: string; color: string; account?: string; iconDomain?: string | null; ref?: string }[];

// DesktopBridge: add
  openDesktopSettings?(): void;
```

## 2. `apps/web/src/components/desktop/integration.ts`

```ts
import { inspectSshKey, providerIconDomain, signInMethods } from "@openpassword/core";

// toQuickItem(): add sign-in methods ("Sign in with Google · me@gmail.com")
    signIn: signInMethods(item, useVault.getState().items).map((m) => ({
      provider: m.provider.id,
      name: m.provider.name,
      color: m.provider.color,
      account: m.account,
      iconDomain: providerIconDomain(m.provider),
      ref: m.ref,
    })),

// handle(): two cases for the SSH agent
    case "ssh-keys":
      return unlocked() ? sshKeys() : [];
    case "ssh-private-key":
      return sshPrivateKey(req.itemId);

/** The SSH agent's key list: public keys only (inspectSshKey reads them without decrypting anything else). */
async function sshKeys() {
  const out: { itemId: string; title: string; publicKey: string }[] = [];
  for (const it of Object.values(useVault.getState().items)) {
    if (it.trashedAt || it.archivedAt || it.category !== "SSH_KEY") continue;
    const f = allFields(it).find((x) => x.type === "sshKey" && x.value);
    const info = f ? await inspectSshKey(f.value) : null;
    if (!info?.publicKey || info.encrypted) continue;
    out.push({ itemId: it.id, title: it.title || info.keyType, publicKey: info.publicKey });
  }
  return out;
}

/** One private key, for a signature the person just approved in the desktop app (never cached there). */
function sshPrivateKey(itemId: string): string | null {
  const it = liveItem(itemId);
  if (it.category !== "SSH_KEY") return null;
  return allFields(it).find((x) => x.type === "sshKey")?.value ?? null;
}
```

## 3. `apps/web/src/components/desktop/desktop-settings.tsx` (optional)

A row linking to the app's own window, where the SSH agent and updates are set:

```tsx
{b.openDesktopSettings && (
  <Row title="More desktop settings" description="SSH agent, updates, start-up and Quick Access.">
    <Button size="sm" onClick={() => b.openDesktopSettings!()}>Open Desktop Settings…</Button>
  </Row>
)}
```

## 4. SSH vault names and `opw` unlock

Also in `apps/web/src/lib/desktop.ts` / `components/desktop/integration.ts`:

```ts
// DesktopRequest: add
  | { type: "cli-unlock-key"; userId: string }

// sshKeys(): each entry also says which vault it's in (the agent's configuration file can choose by vault)
    out.push({ itemId: it.id, title: it.title || info.keyType, publicKey: info.publicKey, vaultId: it.vaultId, vault: vaultName });

// handle(): the account key, for an `opw signin` the person just approved in the desktop app
    case "cli-unlock-key":
      return accountKey(req.userId);   // toB64(await rawSymKey(keys)) while unlocked and signed in as that user, else null
```

Without them the app still works: vault entries in the agent's configuration file are reported as unusable, and
unlocking `opw` says the server's web app is too old.

`tests/ssh.e2e.ts` and `tests/cli-unlock.e2e.ts` use the real web app's answers; `OPENPASSWORD_TEST_OLD_WEB=1` runs
them against a server build that predates this section.
