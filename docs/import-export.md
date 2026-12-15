# Import and export

OpenPassword reads exports from other password managers and browsers, reads and writes the FIDO Credential
Exchange Format (CXF), and has its own passphrase-encrypted export that keeps everything. Import and export run
entirely on your device: files are parsed in the browser (or by `opw`), every item and attachment is encrypted
with the vault key, and only ciphertext goes to the server.

- Web: **Settings › Import** (a guided flow: choose the app, export from it, add the file, review, import) and
  **Settings › Export**.
- CLI: `opw import <file>` and `opw export` (see [CLI](#cli)).
- Code: `packages/core/src/import/` (one importer per format, pure functions, no DOM or Node APIs) and
  `packages/core/src/export/` (encrypted export, CXF writer, scrypt).

## Supported formats

| App | Format(s) | Vaults | Attachments | Passkeys | TOTP | History |
|---|---|---|---|---|---|---|
| 1Password | `.1pux` (`1pux`), CSV (`1password-csv`) | ✅ vaults (`.1pux`) | ✅ | ⚠️ not exported by 1Password | ✅ | ✅ password history |
| Bitwarden | JSON (`bitwarden-json`, also the ZIP with attachments), CSV (`bitwarden-csv`) | collections → vaults, folders → tags | ✅ (ZIP) | ✅ (`fido2Credentials`) | ✅ | ✅ password history |
| LastPass | CSV (`lastpass-csv`) | folders → tags | ❌ not exported | ❌ | ✅ | ❌ |
| Chrome, Edge, Brave (Opera, Vivaldi) | CSV (`chrome-csv`) | — | ❌ | ❌ | ❌ | ❌ |
| Firefox | CSV (`firefox-csv`) | — | ❌ | ❌ | ❌ | dates only |
| Safari / Apple Passwords | CSV (`safari-csv`) | — | ❌ | ❌ not exported | ✅ | ❌ |
| Dashlane | CSV ZIP or single CSV (`dashlane-csv`) | categories → tags | ❌ | ❌ | ✅ | ❌ |
| Proton Pass | JSON in ZIP (`proton-pass-json`), CSV (`proton-pass-csv`) | ✅ vaults | ❌ | ⚠️ not importable | ✅ | ❌ |
| KeePass 2 / KeePassXC | XML (`keepass-xml`) | groups → tags | ✅ (incl. gzip) | ⚠️ KeePassXC passkeys skipped | ✅ (`otp`, legacy `TOTP Seed`) | ✅ entry history |
| Keeper | JSON (`keeper-json`), CSV (`keeper-csv`, no header row) | folders/shared folders → tags | ❌ not exported | ❌ | ✅ | ❌ |
| Enpass | JSON (`enpass-json`) | folders → tags | ✅ (embedded) | ❌ | ✅ | ❌ |
| NordPass | CSV (`nordpass-csv`) | folders → tags | ❌ | ❌ | ❌ | ❌ |
| Any CXF exporter | CXF JSON (`cxf`, also a ZIP with `index.jcf`) | collections → vaults, sub-collections → tags | ❌ (see CXF) | ✅ ES256 | ✅ | ❌ |
| OpenPassword | encrypted `.opwex` (`openpassword-encrypted`), JSON (`openpassword-json`) | ✅ | ✅ (`.opwex`) | ✅ | ✅ | ✅ full item history |
| Anything else | CSV with a header row (`generic-csv`) | — | ❌ | ❌ | ✅ | ❌ |

The format is detected from the file's contents (`detectImportFormat`); choosing the source app restricts
detection to that app's formats and is needed for Keeper's header-less CSV.

A password-protected Bitwarden JSON (“.json (Encrypted)” with a password) is decrypted with that password: enter it
when asked (the CLI prompts for it). Account-restricted Bitwarden exports, Bitwarden exports using Argon2id, and PGP-encrypted
Proton Pass exports can't be read and stop with a message explaining how to export unencrypted.

### What happens on import

- **Categories.** Each entry becomes the closest OpenPassword category (tables below). Unknown types become a
  Secure Note that keeps every field, with a note in the preview.
- **Fields.** Values fill the category's template fields (matched by label, or by 1Password field id); anything
  else becomes a custom field in a section named like the source's section (or "Custom fields"). Hidden/protected
  values become concealed fields; dates become `YYYY-MM-DD`, month/year values `YYYY-MM`.
- **Websites.** Every URL is kept (the first is the primary one); labels are kept when the source has them.
- **Notes, tags, favourites, archive, trash, created/updated times** are kept where the source has them.
  Folders and groups become tags (nested with `/`).
- **One-time passwords** are kept as `otpauth://` URIs or Base32 secrets. Steam Guard secrets (`steam://`)
  become a concealed "Steam Guard secret" field because OpenPassword generates RFC 6238 codes only.
- **Password history** becomes item history, so the item's password history shows the old passwords.
- **Attachments** are read from the file only when the import runs, encrypted with the destination vault's key
  (`encryptFile`) and uploaded; each file is uploaded once per vault even when history versions share it. Files
  over 50 MB are reported and skipped.
- **Duplicates.** An entry is a duplicate when an existing (not deleted) item — or an earlier entry in the same
  file — has the same category, title, username, password and website host (logins), or the same title, fields
  and notes (other categories). Duplicates are skipped by default; the preview has a switch and the CLI has
  `--include-duplicates`.
- **Vaults.** Everything goes into one chosen vault, or — for files with vaults (1Password, Proton Pass,
  Bitwarden collections, CXF collections, OpenPassword) — each source vault can go into a new vault of the same name
  or an existing vault. The source's personal vault maps to the chosen vault. Creating vaults asks for
  confirmation (web dialog; `--create-vaults` plus a prompt or `--yes` in the CLI).
- **Report.** The preview lists entries that can't be imported and items with something left out; the summary
  lists anything that failed to save.

## Field mapping

### 1Password `.1pux`

`.1pux` is a ZIP with `export.attributes`, `export.data` and `files/<documentId>__<fileName>`
(support.1password.com/1pux-format). `export.data` is `accounts[].vaults[].items[]`.

| 1Password | OpenPassword |
|---|---|
| vault `attrs.name`, `desc`, `type` (`P` = personal) | source vault; `P` maps to the chosen vault |
| `categoryUuid` 001…006, 100…115 | Login, Credit Card, Secure Note, Identity, Password, Document, Software License, Bank Account, Database, Driver License, Outdoor License, Membership, Passport, Rewards, SSN, Wireless Router, Server, Email, API Credential, Medical Record, SSH Key, Crypto Wallet; anything else → Secure Note + note |
| `overview.title`, `urls[]` (label + url), `url`, `tags[]` | title, websites (labels kept), tags |
| `favIndex > 0` / `state: archived` | favourite / archived |
| `createdAt`, `updatedAt` (seconds) | created / updated |
| `details.loginFields` with `designation` username / password | username / password fields |
| other `loginFields` (T, E, U, P, TEL, A) with a value | custom fields in "Login fields"; checkboxes, radios and buttons are skipped |
| `details.notesPlain` | notes (Markdown kept) |
| `details.password` (Password category) | password |
| `details.sections[].fields[]` | template field with the same title (or known field id, e.g. `ccnum` → number), else a custom field in the section with that title |
| value kinds `string`, `concealed`, `totp`, `url`, `email`, `phone`, `date`, `monthYear`, `menu`, `gender`, `address`, `creditCardNumber`, `creditCardType`, `sshKey`, `file` | text/multiline, concealed, one-time password, URL, email, phone, date, month/year, menu, menu, address, card number, card type, SSH key, attachment |
| `reference` | text "1Password item <uuid>" (the target gets a new id) |
| `details.documentAttributes` + `files/…` | Document file |
| `details.passwordHistory[]` (`value`, `time`) | item history |
| `details.passkey` | not importable (no private key in the export) → note |

### Bitwarden

| Bitwarden | OpenPassword |
|---|---|
| type 1 Login: `login.username`, `password`, `totp`, `uris[].uri` | Login: username, password, one-time password, websites |
| `login.fido2Credentials[]` (`keyValue` PKCS#8, `credentialId`, `rpId`, `userHandle`, `userName`, `counter`) | passkey fields (P-256 keys; GUID-shaped ids become their 16 bytes) |
| type 2 Secure Note | Secure Note |
| type 3 Card: `cardholderName`, `brand`, `number`, `expMonth`/`expYear`, `code` | Credit Card: cardholder name, type, number, expiry date, verification number |
| type 4 Identity: names, `address1-3`, city, state, postal code, country, company, email, phone, username, `ssn`, `passportNumber`, `licenseNumber` | Identity: first/initial/last name, address, company, email, default phone, username; SSN, passport and licence numbers as fields in Identification |
| type 5 SSH key: `privateKey`, `publicKey`, `keyFingerprint` | SSH Key + public key and fingerprint fields |
| `fields[]` (0 text, 1 hidden, 2 boolean) | custom fields in "Custom fields" (hidden → concealed); type 3 (linked) skipped |
| `folderId` → folder name / `collectionIds` | tag / source vault (first collection) |
| `favorite`, `notes`, `creationDate`, `revisionDate`, `deletedDate`, `passwordHistory` | favourite, notes, times, trash, item history |
| CSV `folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp` | logins and notes; `fields` lines `name: value` → custom fields; card/identity rows are reported (CSV has no details) |

### LastPass

`url,username,password,totp,extra,name,grouping,fav`. Rows with url `http://sn` are secure notes; when `extra`
starts with `NoteType:` the `Key:Value` lines are mapped:

| NoteType | Category | Notable fields |
|---|---|---|
| Credit Card | Credit Card | Name on Card, Type, Number, Security Code, Start Date, Expiration Date (`March,2028` → `2028-03`) |
| Bank Account | Bank Account | Bank Name, Account Type, Routing/Account Number, SWIFT Code, IBAN Number, Pin, Branch Phone |
| Address | Identity | names, Gender, Birthday, Company, Address 1-3, City / Town, State, Zip, Country, Email, phones |
| Driver's License | Driver License | Number, Expiration Date, License Class, Name, Date of Birth, Sex, Height, State, Country, address |
| Passport | Passport | Type, Name, Country, Number, Sex, Nationality, Issuing Authority, dates |
| Social Security | SSN | Name, Number |
| Server / Database / Email Account / Wi-Fi Password / Software License / Membership / SSH Key | the matching category | |
| anything else (Insurance, Custom…) | Secure Note | every line as a custom field |

`Notes:` (which may span several lines) becomes the item's notes; `grouping` becomes a tag; `fav` = favourite.

### Browsers and simple CSVs

| Source | Columns read |
|---|---|
| Chrome / Edge / Brave | `name` → title (else the host), `url`, `username`, `password`, `note` |
| Firefox | `url` (title = host), `username`, `password`, `httpRealm` (→ notes), `formActionOrigin` (→ second website), `timeCreated`, `timePasswordChanged`; `chrome://FirefoxAccounts` rows are skipped |
| Safari / Apple Passwords | `Title`, `URL`, `Username`, `Password`, `Notes`, `OTPAuth` |
| 1Password CSV | `Title`, `Url`, `Username`, `Password`, `OTPAuth`, `Favorite`, `Archived`, `Tags` (`;`), `Notes` |
| Generic CSV | title/name, url/website/uri, username/login/email, password, otp/totp/otpauth, notes/note/comments/extra, tags/folder/grouping, favorite, archived |

A row with only notes becomes a Secure Note; an empty row is reported as skipped.

### Dashlane, Proton Pass, KeePass, Keeper, Enpass, NordPass

| Source | Mapping |
|---|---|
| Dashlane `credentials.csv` | `title`, `url`, `username` (+ `username2`, `username3` as fields), `password`, `note`, `otpSecret`, `category` → tag |
| Dashlane `securenotes.csv` / `payments.csv` / `ids.csv` / `personalInfo.csv` | Secure Note / Credit Card or Bank Account / Passport, Driver License, SSN or Identity (ID card) / Identity |
| Proton Pass JSON | vaults → source vaults (first = personal); `login` (`itemEmail`, `itemUsername`, `password`, `urls`, `totpUri`), `note`, `alias` (→ login with the alias address), `creditCard`, `identity`; `extraFields` (text, hidden, totp) → "Custom fields"; `pinned` → favourite; `state 2` → trash |
| Proton Pass CSV | `type`, `name`, `url`, `email`, `username`, `password`, `note`, `totp`, times, `vault` → source vault |
| KeePass XML | `Title`, `UserName`, `Password`, `URL` (+ `KP2A_URL*` → more websites), `Notes`, `otp` / `TOTP Seed` + `TOTP Settings`, other strings → custom fields (protected → concealed), `Tags` and the group path → tags, `Binary` refs → attachments, `Times`, `Expires` → "expires" date, `History` → item history; the recycle bin is skipped |
| Keeper JSON | `$type` → category (login, bankCard, bankAccount, address/contact, sshKeys, databaseCredentials, serverCredentials, encryptedNotes, driverLicense, passport, softwareLicense, membership, wifiCredentials, ssnCard…); `login`, `password`, `login_url`, `notes`; typed `custom_fields` (`$oneTimeCode`, `$paymentCard`, `$bankAccount`, `$name`, `$address`, `$phone`, `$keyPair`, `$host`, `$pinCode`, `$text:Label`…) → fields; `folders` → tags |
| Keeper CSV | `Folder, Title, Login, Password, Website Address, Notes, Shared Folder`, then custom field name/value pairs (`TFC:Keeper` = TOTP) |
| Enpass JSON | `category` / `template_type` → category; fields by `type` (username, password, url, email, totp, cc*, section → section title); `sensitive` → concealed; deleted fields skipped; `folders` → tags; `attachments[].data` → attachments; `archived`, `trashed`, `favorite` |
| NordPass CSV | `type` password/note/credit_card/identity (`folder` rows define folders); `additional_urls` and `custom_fields` are JSON arrays; `folder` → tag |

## Credential Exchange Format (CXF)

OpenPassword reads and writes the JSON of the FIDO Alliance Credential Exchange Format v1.0
(fidoalliance.org/specs/cx/cxf-v1.0-ps-20250814.html): a header (`version {major: 1, minor: 0}`,
`exporterRpId`, `exporterDisplayName`, `timestamp`) with `accounts[]`, each with `collections[]` and `items[]`.
Item ids are base64url; times are seconds.

**Export** writes one account (you) with one collection per vault:

| OpenPassword | CXF credential |
|---|---|
| username + password fields | `basic-auth` (`username` string, `password` concealed-string) |
| passkey fields | `passkey` (`credentialId`, `rpId`, `username`, `userDisplayName`, `userHandle`, `key` = base64url PKCS#8) |
| one-time password fields | `totp` (`secret`, `period`, `digits`, `algorithm`, `issuer`, `username`) |
| notes | `note` |
| websites | item `scope.urls` |
| Credit Card | `credit-card` (number, fullName, cardType, verificationNumber, pin, expiryDate / validFrom as year-month) |
| Identity names / first address | `person-name` / `address` |
| API Credential | `api-key` |
| SSH Key (unencrypted Ed25519) | `ssh-key` (`keyType` ssh-ed25519, PKCS#8 `privateKey`, `keyComment`) |
| Wireless Router | `wifi` (ssid, passphrase, networkSecurityType) |
| SSN / Driver License / Passport | `social-security-number` / `drivers-license` / `passport` |
| every other field | `custom-fields`, one per section (label = section title), each `EditableField` with its label and `fieldType` |
| favourite, tags, created/updated | item `favorite`, `tags`, `creationAt`, `modifiedAt` |
| category, archived | item extension `{ "name": "openpassword.app/item", "category": …, "archived": … }` so an OpenPassword → OpenPassword round trip keeps them (other importers ignore unknown extensions) |

**Import** maps those credentials back, plus `generated-password` (→ password), `identity-document` (→ an
"Identity document" section), `address.tel` (→ phone), Android app ids in `scope.androidApps` (→ fields),
`item-reference` (→ text), and nested collections (→ tags). A ZIP containing `index.jcf` is accepted too.

Not supported:

- **File contents** (`file` credentials). CXF keeps documents outside the JSON; the export leaves attachments
  and Document files out (with a note), and imported `file` credentials are reported. Use the OpenPassword
  encrypted export to keep files.
- **Passkey extensions** (`fido2Extensions`: hmac-secret credentials, credBlob, large blob, payments,
  supplemental keys) and non-ES256 passkeys: OpenPassword's authenticator is ES256 only, so these are reported and
  left out.
- SSH keys other than unencrypted Ed25519 are exported as a concealed custom field, not `ssh-key`.
- Item history, share links and "sign in with" links to other items aren't part of CXF.
- Credential types OpenPassword has no place for (e.g. new types in later versions) are reported and skipped.
- The Credential Exchange Protocol (CXP, the encrypted app-to-app transfer) isn't implemented: this is file-based.

## OpenPassword encrypted export (`.opwex`)

The encrypted export holds everything in the chosen vaults: every item (all fields, sections, websites, notes,
tags, favourites, archive state) with its **full history**, every attachment (including files only referenced by
history versions), and the vaults' names, descriptions, icons and colours. Share links and items in Recently
Deleted aren't included. Importing creates new item ids; the vault mapping works as for other imports.

### File layout (version 1)

```
offset  size  content
0       9     magic "OPWEXPORT" (ASCII)
9       4     header length H (unsigned 32-bit, big-endian), at most 65 536
13      H     header: UTF-8 JSON (below)
13+H    …     segments: segment i = AES-256-GCM ciphertext of plaintext chunk i ‖ 16-byte tag
```

Header:

```json
{
  "format": "openpassword-encrypted-export",
  "version": 1,
  "kdf": { "name": "scrypt", "N": 131072, "r": 8, "p": 1, "salt": "<base64, 16 random bytes>" },
  "cipher": { "name": "AES-256-GCM", "segmentSize": 1048576, "noncePrefix": "<base64, 7 random bytes>" },
  "createdAt": "2026-12-14T10:00:00.000Z",
  "app": "OpenPassword",
  "contents": "zip"
}
```

- **Key:** `key = scrypt(NFKC(passphrase), salt, N, r, p, dkLen = 32)` (RFC 7914). The defaults (N = 2¹⁷,
  r = 8, p = 1: 128 MiB, ≈1 s in a browser) follow OWASP's minimum for scrypt. Readers refuse
  N > 2²⁰, r > 32, p > 16 or more than 1 GiB of memory, so a crafted file can't exhaust memory.
- **Encryption:** the plaintext is split into `segmentSize` chunks (the last may be shorter, or empty when the
  plaintext is empty — there is always at least one segment). Chunk *i* is encrypted with AES-256-GCM,
  nonce = `noncePrefix (7 bytes) ‖ i (4 bytes, big-endian) ‖ last (1 byte: 0x01 for the final segment,
  else 0x00)`, and additional authenticated data = the exact header bytes.
- **Integrity:** every segment authenticates the header (so the KDF parameters, salt and version can't be
  changed), the counter stops reordering, and the last-segment flag stops truncation at a segment boundary. A
  wrong passphrase and a modified file fail the same way ("Wrong passphrase, or the file was changed or damaged").
- **Versioning:** `version` is checked first; a newer version tells the person to update OpenPassword. A future
  version can change the KDF (e.g. Argon2id) or the payload under a new number.

### Payload

The decrypted payload is a ZIP archive:

```
export.json     manifest (below)
files/<fileId>  each attachment, decrypted, named by its fileId in the export
```

```json
{
  "format": "openpassword-export",
  "version": 1,
  "exportedAt": "2026-12-14T10:00:00.000Z",
  "app": "OpenPassword",
  "account": { "name": "Taylor", "email": "taylor@example.com" },
  "vaults": [{ "id": "…", "name": "Personal", "description": "", "icon": "personal", "color": "#4f7cff", "type": "personal" }],
  "items": [ /* OpenPassword Item objects (types.ts) without `shares`, including `history` */ ],
  "files": [{ "fileId": "…", "name": "scan.pdf", "size": 1234, "mime": "application/pdf", "path": "files/…" }]
}
```

The plain **JSON export** is `export.json` alone (no attachments); it imports the same way.

## Plain exports

CSV (logins and notes, the columns of 1Password's CSV plus `Category`), JSON and CXF are not encrypted. They're
behind the account's **Allow export** policy (Admin › Policies), like the encrypted export, and need a
confirmation: the web app asks for the account password and warns that the file isn't encrypted; the CLI warns
and asks (or needs `--yes`).

## CLI

```sh
opw import <file> [--format auto|1pux|bitwarden-json|…] [--vault <vault>] [--create-vaults] [--include-duplicates] [--dry-run] [--yes]
opw export [--format openpassword|cxf|csv|json] [-o <file>] [--vault <vault>] [--yes] [--force] [--file-mode 0600]
```

- `--dry-run` shows the counts per category, the vault mapping, entries that can't be imported and notes,
  without saving.
- The passphrase for `.opwex` files is read with hidden input (twice when exporting), from the next line of stdin
  when it isn't a terminal, or from `OPENPASSWORD_EXPORT_PASSPHRASE`.
- These commands' `--format` is the file format; use `--json` (or `OPENPASSWORD_FORMAT=json`) for JSON output.
- `opw export` writes to stdout only when it's piped; the output file is created 0600.

## Security notes

- Exports from other apps (and plain exports) are plaintext: the web app reads them in memory and never uploads
  them; both the web app and the CLI remind you to delete the file.
- XML is parsed by a small parser that never resolves external entities and rejects DTDs with internal subsets.
- ZIP entries are checked against their CRC-32; damaged archives are rejected.
