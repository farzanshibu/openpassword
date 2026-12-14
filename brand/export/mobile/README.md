# Mobile icons (apps/mobile)

`npm run integrate` (or `node scripts/integrate.mjs mobile`) copies the files the Expo config uses into
`apps/mobile/assets`. The generated `ios/` and `android/` projects pick them up on the next
`npx expo prebuild --clean`.

## iOS

| File | Goes to | Notes |
| --- | --- | --- |
| `ios/OpenPassword.icon/` | the `.icon` folder in `apps/mobile/assets` (`ios.icon`) | Icon Composer document: Liquid Glass, light/dark/tinted/clear from one file (Expo SDK 54+) |
| `ios/icon-1024.png` | `assets/images/icon.png` (top-level `icon`) | Opaque 1024, no alpha (App Store) |
| `ios/icon-1024-dark.png`, `ios/icon-1024-tinted.png` | `ios.icon: { light, dark, tinted }` | Only if you need the iOS 18-style set instead of the `.icon` |
| `ios/preview/*.png` | — | `ictool` renders of every appearance, for reviews |

## Android (Expo config)

| File | Goes to |
| --- | --- |
| `android/expo/android-icon-foreground.png` | `android.adaptiveIcon.foregroundImage` (1024, the O inside the 66 dp safe circle) |
| `android/expo/android-icon-background.png` | `android.adaptiveIcon.backgroundImage` (iris gradient); `backgroundColor: "#3A52E3"` |
| `android/expo/android-icon-monochrome.png` | `android.adaptiveIcon.monochromeImage` (themed icons, Android 13+) |
| `android/expo/icon.png` | fallback `icon` (opaque 1024) |
| `android/expo/notification-icon.png` | `expo-notifications` plugin `icon` (96 px, white + alpha); `color: "#3A52E3"` (not configured today) |
| `android/expo/splash-icon.png` | `expo-splash-screen` `image` on an iris background (`#3A52E3`; dark: `#101341`) |
| `android/expo/splash-mark.png` | splash `image` if the splash background is neutral (the full tile) |
| `android/expo/favicon.png` | `web.favicon` (48 px) |
| `android/play-store-512.png` | Play Console listing icon (opaque, Play applies the mask) |

## Android (native `res/`, for a prebuilt / bare project)

`android/res/` is drop-in: `mipmap-*/ic_launcher_{foreground,background,monochrome}.png` (108 dp),
`mipmap-anydpi-v26/ic_launcher{,_round}.xml` (adaptive icon), legacy `ic_launcher{,_round}.png` (48 dp),
`drawable-*/ic_stat_openpassword.png` (24 dp notification icon) and `values/ic_launcher_background.xml`.
