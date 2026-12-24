Signed builds of OpenPassword {VERSION}. The app's version number is unchanged; only the signing differs from
[v{VERSION}]({REPO}/releases/tag/v{VERSION}), which stays available and has everything else (server image, macOS and
Linux apps, CLI, browser extension).

| File | Signed? | Notes |
| --- | --- | --- |
| `app-v{VERSION}-signed.apk` | **Yes**, our release key | Android 9+. Allow installing from the source you downloaded it with |
| `app-v{VERSION}-signed-wear.apk` | **Yes**, our release key | Wear OS 3+ (Android 11) watches, next to the signed phone app; install with `adb` |
| `app-v{VERSION}-signed.aab` | **Yes**, our release key | For uploading to an app store |
| `app-v{VERSION}-signed.exe` | **Yes, self-signed** | Windows desktop installer |
| `opw-v{VERSION}-signed.exe` | **Yes, self-signed** | Windows command line |
| `windows-signing-certificate.cer` | (public certificate) | To check the Windows signatures |
| `app-v{VERSION}-unsigned.ipa` | **No** | For developers: it can't be installed as it is. Includes the Apple Watch app |

**Windows:** the certificate is self-signed, not from a public certificate authority. Windows still warns about an
unknown publisher and SmartScreen may still stop the first start, unless you import the certificate yourself.

**iPhone:** there's no installable iOS download. Build it for your own device with Xcode:
[docs/CODE_SIGNING.md]({REPO}/blob/v{VERSION}-signed/docs/CODE_SIGNING.md).

How to verify and install: [docs/CODE_SIGNING.md]({REPO}/blob/v{VERSION}-signed/docs/CODE_SIGNING.md). Checksums are in
`SHA256SUMS-signed.txt`. Signing certificate fingerprints:

