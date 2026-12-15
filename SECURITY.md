# Security policy

OpenPassword stores people's most sensitive data, so we take reports seriously and fix confirmed issues
before anything else.

## Reporting a vulnerability

**Please don't open a public issue.** Report privately through GitHub's **private vulnerability reporting** (the
repository's *Security* tab → *Report a vulnerability*).

A running server publishes whom to tell about that installation at `/.well-known/security.txt`, from its operator's
`SECURITY_CONTACT` setting ([docs/self-hosting.md](docs/self-hosting.md#security-contact)).

Include what you found, the version (`GET /api/health` shows it) or commit, how to reproduce it, and what an attacker
gains. A proof of concept helps; please use your own test installation and accounts, never other people's data.

What to expect:

- an acknowledgement within 3 working days, and an assessment within 10;
- a fix, a release and a GitHub security advisory for confirmed issues, coordinated with you — we aim for 90 days
  at most, much sooner for anything severe;
- credit in the advisory and the changelog, if you'd like it.

We won't take legal action over research done in good faith within this policy: test only against installations
you own or have permission to test, don't access or keep other people's data, don't degrade service for others,
and give us reasonable time to fix before disclosing.

## Supported versions

Security fixes go into the latest release. Self-hosters should stay on it: upgrading is a `docker compose pull`
(or rebuild) away, and the database is migrated automatically (see [docs/self-hosting.md](docs/self-hosting.md#upgrading)).

## Threat model (summary)

Details: [security design](docs/security-whitepaper.md), [threat model](docs/threat-model.md), [audit scope](docs/audit-scope.md).

**What we protect.** Vault contents — items, vault names, attachments — are end-to-end encrypted on the device
(AES-256-GCM, keys derived from the account password and a 160-bit Secret Key that only exists on the person's devices and Emergency Kit).
Sign-in uses SRP-6a, so the server never sees the password or anything that lets it sign in as the person.

| Attacker | What they get | What protects people |
| --- | --- | --- |
| Network attacker | Nothing useful | HTTPS everywhere (the app refuses insecure contexts), HSTS, `Secure`/`HttpOnly` cookies; SRP mutual authentication |
| Someone with a copy of the database or a backup | Account metadata (emails, names, vault membership, item counts/sizes/times, activity log with IP addresses), SRP verifiers, ciphertext | Encryption keys never reach the server; the Secret Key makes offline guessing of SRP verifiers infeasible; encrypted backups (`BACKUP_PASSPHRASE`) |
| Someone who controls the running server | Everything above, live; could serve modified JavaScript to the **web app**, or withhold/roll back data | Native clients (browser extension, desktop, CLI, mobile) ship their own code and verify the server's SRP proof; per-item ciphertext is bound to its id. Approving a new SSO device runs a PAKE keyed by a code the person types, so the server can't swap in its own key and receive the account key ([docs/device-linking.md](docs/device-linking.md)). Keep the server patched and access to it tight — this is the main residual risk of any web-based password manager |
| A malicious or careless administrator | Account management: invite/remove people, grant vault access, start account recovery | Admins can't read vaults they aren't given; recovery needs the person to set a new password from an emailed link, and the person's own sign-in **cancels** a pending recovery (with notifications and a cooldown) |
| Other accounts on the same server | Nothing | Every query is scoped to the signed-in account and vault access; cross-account tests in the e2e suite |
| Online guessing | Rate-limited attempts | Per-IP / per-account / per-email rate limits that survive restarts, decoy SRP parameters for unknown emails, optional two-factor (authenticator app with replay protection, security keys with counter/clone checks) |
| Someone who finds a recovery code (individual/family accounts) | Nothing without the account's email inbox (and the second factor, when on) | Recovery needs the emailed code and the second factor; any sign-in by the person cancels it and locks the code for 24 hours; an optional 24/72-hour wait; email at every step ([docs/recovery-codes.md](docs/recovery-codes.md)). Control of the email inbox is part of the boundary for whoever holds the code |
| Someone with a lost or stolen device | What that device kept: an offline copy (encrypted with the password) and the saved Secret Key | Settings → Devices → Remove… signs it out and tells it to delete its data on next contact; **Regenerate Secret Key** makes the saved one useless and signs out every other device ([docs/account-security.md](docs/account-security.md)) |
| A thief with an unlocked device | Whatever is unlocked | Auto-lock (idle, hidden, policy-capped), keys only in memory, offline copies encrypted with the account password, remote sign-out |

**Out of scope:** malware on the person's own device, physical attacks on an unlocked device, social engineering,
volumetric denial of service, and self-hosting mistakes the documentation warns about (e.g. publishing the app port
without a reverse proxy, which lets clients forge `X-Forwarded-For`).

**Known limitations** are listed in the [README](README.md#known-limitations). Notably, there has been no
independent security review so far.
