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

How it's verified on the desktop side today: `tests/ssh.e2e.ts` (with test-only keys standing in for the vault page's
answers) and `tests/quick-access-icons.e2e.ts` (canned search results with sign-in methods). Once the web change is in,
the SSH test can create an SSH Key item via the API instead.
