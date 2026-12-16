// Package native talks to an OpenPassword server directly, with the end-to-end encryption done in this process: no
// `opw connect` in between. It is a Go implementation of the client protocol in packages/core and of the TypeScript
// SDK's behaviour (packages/sdk), using only the standard library.
//
//	c, err := native.SignInWithToken(ctx, os.Getenv("OPENPASSWORD_SERVICE_ACCOUNT_TOKEN"))
//	if err != nil { … }
//	defer c.Close(ctx)
//	password, err := c.Secret(ctx, "opw://Production/Database/password")
//
// What happens on the wire is what the apps do:
//
//   - Signing in is SRP-6a (RFC 5054 4096-bit group, SHA-256). The SRP secret and the key that opens the account's
//     keys come from the account password (NFKD, PBKDF2-HMAC-SHA256, as many rounds as the server says, 650,000 for
//     new accounts) and the Secret Key (HKDF-SHA256), so neither is ever sent. The server's proof is checked first.
//   - The account's private key is an X-Wing seed (X25519 + ML-KEM-768), stored encrypted with the account key
//     (AES-256-GCM). Vault keys are wrapped to it, or to a group's key, with X-Wing + HKDF-SHA256 + AES-256-GCM.
//   - Vault names and items are AES-256-GCM with the vault key, bound to the vault's or item's id; attachments are
//     bound to their SHA-256, which is checked on download.
//
// The decrypted data and the keys stay in memory while the Client is open; Close ends the server session. Nothing
// is written to disk.
//
// Vault permissions are honoured as the TypeScript SDK honours them: without "View and copy passwords" in a vault,
// concealed values aren't returned (the vault key itself can't be withheld from someone who can view items, so this,
// like in the apps, is a guard rail rather than a wall).
//
// Known differences from the TypeScript SDK: international domain names in website addresses aren't converted to
// punycode before they're compared; lists are sorted by an approximation of the apps' locale-aware order; security
// keys, Duo and single sign-on can't be used to sign in; sharing vaults, share links and the password generator aren't
// part of this package.
package native
