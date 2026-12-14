# Code signing

What is signed, with what, and how to check it. Everything here uses free credentials.

| Platform | Signed with | Built by | What it gives | What it doesn't |
| --- | --- | --- | --- | --- |
| Android APK, AAB | Our own release keystore | CI | Installable release builds; updates install over older ones | Not from Google Play; no Play Protect reputation |
| Windows installer, CLI | A **self-signed** certificate | CI | Files that can't be altered without breaking the signature, for people who check or import the certificate | **No public trust.** Windows still says the publisher is unknown, and SmartScreen may still warn |
| iOS | Your own Apple account, on your Mac | You | The app on your own devices | No download for others, no App Store, and no AutoFill with a free account |
| macOS, Linux, extension, server image | Not signed by this process | CI (`vX.Y.Z`) | See the [release notes](../CHANGELOG.md) | macOS needs a paid Developer ID |

Signed builds are published as their own release, `vX.Y.Z-signed`, next to the unsigned `vX.Y.Z`, which is never
changed. The app's version number is the same in both.

## Certificate fingerprints

[`signing/identities.env`](../signing/identities.env) lists the public fingerprints of the two certificates, and
[`signing/windows-signing-certificate.cer`](../signing/windows-signing-certificate.cer) is the public Windows
certificate. CI refuses to sign with any other key, so a swapped secret can't quietly change who signs.

## Creating the credentials (once)

Needs a JDK (`keytool`), `openssl` and, for uploading, `gh` signed in to the repository.

```sh
scripts/signing/generate-credentials.sh            # creates what's missing; never overwrites
scripts/signing/generate-credentials.sh --upload   # also stores them as GitHub Actions secrets
```

It writes to `~/.openpassword-signing` (change with `OPENPASSWORD_SIGNING_DIR`; it must be outside the repository):

| File | What it is |
| --- | --- |
| `android-release.p12`, `android-password.txt` | Android keystore (RSA 4096, about 27 years, alias `openpassword`) |
| `windows-codesign.pfx`, `windows-password.txt` | Windows certificate and key (RSA 4096, SHA-256, code signing only, 5 years) |
| `windows-signing-certificate.cer` | The public certificate |

**Back that folder up now**, encrypted, somewhere that isn't this computer. CI never creates keys.

When you release a new version, also give Android a higher build number (`android.versionCode` in
`apps/mobile/app.config.ts`; unset means 1, as in 0.1.0), or app stores and some installers won't treat it as an update.

## GitHub secrets

`--upload` sets them. By hand (Settings → Secrets and variables → Actions, or `gh secret set NAME < file`):

| Secret | Value |
| --- | --- |
| `ANDROID_KEYSTORE_BASE64` | `base64 < android-release.p12` |
| `ANDROID_KEYSTORE_PASSWORD` | contents of `android-password.txt` |
| `ANDROID_KEY_ALIAS` | `openpassword` |
| `ANDROID_KEY_PASSWORD` | the same as the keystore password (PKCS12 has one) |
| `WINDOWS_CERTIFICATE_BASE64` | `base64 < windows-codesign.pfx` |
| `WINDOWS_CERTIFICATE_PASSWORD` | contents of `windows-password.txt` |

Anyone who can push a workflow to the repository can use these secrets. Keep write access narrow.

## Running a signed build

Workflow: [`.github/workflows/release-signed.yml`](../.github/workflows/release-signed.yml).

- **Dry run** (builds, signs, verifies, publishes nothing): Actions → Signed release → Run workflow, or
  `gh workflow run release-signed.yml`.
- **Release:** the tag must be `v` + the current version + `-signed`:

  ```sh
  git tag -a vX.Y.Z-signed -m "OpenPassword X.Y.Z, signed builds" && git push origin vX.Y.Z-signed
  ```

The Android app is built in a job that has no key; a second job signs it with `scripts/signing/sign-android.sh`. On
Windows the certificate is imported for the packaging step only and removed again. Each signing job fails if a
signature doesn't verify or isn't ours.

## Verifying

**Android** (`apksigner` is in the SDK's `build-tools`):

```sh
apksigner verify --verbose --print-certs app-vX.Y.Z-signed.apk     # SHA-256 digest = ANDROID_CERT_SHA256
jarsigner -verify app-vX.Y.Z-signed.aab                            # "jar verified."
keytool -printcert -jarfile app-vX.Y.Z-signed.aab                  # the same SHA-256
```

The self-signed warnings `jarsigner` prints are expected: Android identifies an app by its key, not by an authority.

**Windows** (PowerShell):

```powershell
$s = Get-AuthenticodeSignature .\app-vX.Y.Z-signed.exe
$s.SignerCertificate.Thumbprint      # must equal WINDOWS_CERT_SHA1
$s.Status                            # "Valid" only after you import the certificate; otherwise an untrusted-root error
```

With the Windows SDK: `signtool verify /pa /v app-vX.Y.Z-signed.exe`. On macOS or Linux:
`osslsigncode verify -CAfile cert.pem app-vX.Y.Z-signed.exe` (convert the `.cer` with
`openssl x509 -inform DER -in windows-signing-certificate.cer -out cert.pem`).

**Checksums:** `sha256sum -c SHA256SUMS-signed.txt`.

## Installing

**Android:** copy the `.apk` to the phone and open it, allowing your browser or file manager to install apps. Or
`adb install app-vX.Y.Z-signed.apk`. If a debug or unsigned build is installed, uninstall it first: Android won't
replace an app signed with a different key. The `.aab` can't be installed directly; it's for app stores.

**Windows:** run `app-vX.Y.Z-signed.exe`. Expect an "unknown publisher" warning (SmartScreen: *More info → Run
anyway*). To make your own computer trust the publisher, first compare the certificate's thumbprint with
`WINDOWS_CERT_SHA1`, then, in an administrator PowerShell:

```powershell
Import-Certificate -FilePath .\windows-signing-certificate.cer -CertStoreLocation Cert:\LocalMachine\Root
Import-Certificate -FilePath .\windows-signing-certificate.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher
```

This means your computer trusts anything signed with that key for code signing. Do it only if you trust whoever
holds it, and remove it when you no longer need it
(`Remove-Item Cert:\LocalMachine\Root\<thumbprint>`, same for `TrustedPublisher`). Importing does not guarantee that
SmartScreen stays quiet: it judges reputation separately.

This project builds an NSIS `.exe` installer. It builds no MSI or MSIX packages. (A self-signed MSIX would not install
at all until the certificate was imported as above.)

The desktop app's auto-update (off by default) checks that an update comes from the same publisher, which for a
self-signed certificate works only on computers that imported it.

## iOS

### What a free Apple account can't do

Apple's [supported capabilities](https://developer.apple.com/help/account/reference/supported-capabilities-ios) table
gives a free account **App Groups and Keychain Sharing, but not AutoFill Credential Provider** (nor Associated
Domains). OpenPassword's AutoFill extension needs it. So:

| | Free Personal Team | Paid Apple Developer Program |
| --- | --- | --- |
| The app on your own iPhone | Yes, with `--without-autofill` | Yes |
| Password and passkey AutoFill | **No** | Yes |
| How long it runs | 7 days, then build again | 1 year |
| Devices | up to 3 | up to 100 per type |
| TestFlight, App Store | No | Yes |

Free teams are also limited to 10 app identifiers per 7 days and 3 installed apps per device
([Apple](https://developer.apple.com/help/account/basics/about-your-developer-account)).

### Why CI doesn't sign it

A free account's certificate and profile come from Xcode on your Mac, the profile expires after 7 days, and the signed
app carries your Apple account's name and your devices' identifiers, which shouldn't be published. So the signed
release contains only `app-vX.Y.Z-unsigned.ipa`, built to show the app compiles for real devices. It has no
signature and no entitlements and can't be installed as it is.

### Signing on your Mac

Needs Xcode with your Apple account added (Settings → Accounts), and the iPhone connected with Developer Mode on
(Settings → Privacy & Security).

```sh
cd apps/mobile
xcrun xctrace list devices                 # the iPhone's UDID
scripts/ios-personal.sh --team YOURTEAMID --bundle-id com.yourname.openpassword --device UDID --without-autofill
```

- `--bundle-id` must be an identifier nobody else has registered.
- Without `--without-autofill` the script asks Apple for the full set of capabilities, which works with a paid team and
  fails with a free one. It never drops AutoFill unless you ask.
- It verifies the signature, prints when the profile expires, installs the app and leaves
  `.build-ios/personal/app-vX.Y.Z-personal-signed.ipa`.
- First start: Settings → General → VPN & Device Management → trust your account.

### Renewing every 7 days

Connect the phone and run the same command again. Installing over the existing app keeps its data. If the app was
removed, sign in again (keep your Secret Key and recovery code somewhere other than this app). With a free account
there's no way to renew without the Mac, and nothing here extends the 7 days.

## Rotating keys

Never regenerate a key just because a build failed. Rotate when a key or its password may have leaked, when someone
who had it shouldn't any more, or when the Windows certificate nears its end (5 years; timestamped signatures stay
valid after it).

**Windows:** move the old `windows-codesign.pfx`, `windows-password.txt` and `.cer` out of the signing folder, run the
script with `--upload`, and commit the new `signing/` files in a reviewed change. People who imported the old
certificate must remove it and import the new one.

**Android is different: the key is the app's identity.** A new key means installed apps can't update: people have to
uninstall, which deletes the app's data on that phone. If the old key is still yours, rotate with a lineage instead,
so Android 9 and later accept the new one:

```sh
apksigner rotate --out lineage.bin --old-signer --ks old.p12 --new-signer --ks new.p12
# then sign with: apksigner sign --lineage lineage.bin --ks old.p12 --next-signer --ks new.p12 app.apk
```

Keep `lineage.bin` with the keys, change `sign-android.sh` to use it, and test an upgrade from the old build before
releasing. Google Play manages upload keys separately.

If a key leaked, also delete the GitHub secrets, say so in the release notes, and consider the builds signed with it
after the leak as untrusted.

## Recovering

GitHub secrets **cannot be read back**. The only source for recovery is your backup of `~/.openpassword-signing`.
Restore it, check the fingerprints against `signing/identities.env`, then run the script with `--upload` again.

```sh
keytool -list -v -keystore ~/.openpassword-signing/android-release.p12 -storetype PKCS12 \
  -storepass:file ~/.openpassword-signing/android-password.txt | grep SHA256
openssl x509 -inform DER -in ~/.openpassword-signing/windows-signing-certificate.cer -noout -fingerprint -sha1
```

Lost without a backup: the Windows certificate can be replaced (a rotation). The Android key cannot; updates to
already installed apps are then impossible.
