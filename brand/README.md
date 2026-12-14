# OpenPassword brand

![Contact sheet](contact-sheet.png)

## The mark: “the Open Key”

A bold **O with one segment cut out on the diagonal and drawn part of the way out of its slot**: the ring
(snow) and the key (mist), set on an iris-blue rounded tile.

The ring is **open**: nothing is hidden, you can see exactly how it is put together. The key is cut from
the ring itself, so it fits one place only, and it is yours to take. The drawn-out piece is the one detail
that makes the mark ours. Everything else is deliberately quiet: two filled shapes, one softened corner
radius, no strokes, no sharp points, two colours on one field, so it still reads at 16 px and in a single
colour.

It uses no keyhole, numeral, shield, padlock or password dots, so it doesn’t borrow from other password
managers’ marks, and the single square-cut key keeps it clear of the familiar ring logos (power button,
sync arrows, knots). The rejected directions are in
[docs/openpassword-rejected.png](docs/openpassword-rejected.png).

## Files

| Master (`masters/`) | Use |
| --- | --- |
| `mark.svg` | **The logo.** Tile + ring and key. UI, desktop and extension icons ≥ 48 px |
| `mark-small.svg` | Small optical size: smaller bore, wider joints, one tone. Anything drawn at ≤ 32 px |
| `mark-dark.svg` | Midnight tile, for dark contexts that need a quieter mark |
| `mark-mono.svg` | One colour: the tile with the O knocked out (print, embossing, single-ink) |
| `glyph.svg` / `glyph-mono.svg` | The O alone (two-tone on iris; one colour). viewBox = ink bounds + 24 units clear space |
| `glyph-small-mono.svg` | The small-size O alone (notification icons) |
| `template-glyph.svg` / `template.svg` | Black + alpha template images (macOS menu bar, Safari toolbar). The exports use the glyph alone; `template.svg` is the tile variant |
| `app-icon.svg`, `-dark`, `-tinted` | Full-bleed 1024 squares for platforms that apply their own mask (iOS, Android, apple-touch-icon, PWA maskable) |
| `app-icon-macos.svg` | Flat fallback for the classic macOS grid (824 body on 1024 + system shadow) |
| `OpenPassword.icon/` | **Icon Composer document** (Liquid Glass): back group = ring, front group = key; light and dark backgrounds |
| `wordmark.svg` / `wordmark-light.svg` | “OpenPassword” in Manrope Bold, −1.2 % tracking, as outlines |
| `lockup-horizontal(-light, -mono).svg` | Tile + wordmark. Tile height = 2.1 × cap height, gap = 0.6 × cap height |
| `logo-64.json` | The tile, ring, key and the small mark as compact 64-unit path data, for inlining in code |

Exports for every platform are in `export/` (see [Platforms](#platforms)); `contact-sheet.png` shows all of them.

## Palette

OKLCH is the definition (`scripts/geometry.mjs`); hex is derived.

| Token | Hex | OKLCH | Role |
| --- | --- | --- | --- |
| irisTop | `#4063F0` | 0.56 0.215 268 | Field, top of the vertical gradient |
| irisBottom | `#353FD6` | 0.47 0.225 271 | Field, bottom |
| iris (flat) | `#3A52E3` | 0.515 0.22 269.5 | Single-colour stand-in for the gradient (emails, Android background colour) |
| mist | `#B0CBFF` | 0.84 0.08 264 | The key on iris |
| snow | `#F8FAFE` | 0.985 0.006 265 | The ring; text on dark |
| midnightTop | `#1F2867` | 0.31 0.11 272 | Dark field, top |
| midnightBottom | `#101341` | 0.22 0.085 274 | Dark field, bottom |
| irisGlow | `#6187FF` | 0.66 0.19 268 | The key on midnight |
| ink | `#101428` | 0.20 0.04 272 | Wordmark and one-colour mark on light |

Contrast (checked by `masters.mjs` on every run): snow on iris 4.7–7.1 : 1, mist on iris 4.5 : 1, snow on
midnight 12.9 : 1, iris glow on midnight 5.4 : 1, ink on white 18.2 : 1.

## Usage

- **Clear space:** keep a quarter of the tile’s width clear on every side of the mark and the lockups.
- **Minimum size:** the tile reads down to 16 px, but below 32 px always use `mark-small.svg` (the exports
  already do). The lockup needs a tile of at least 20 px.
- **Optical sizes:** ≤ 32 px → small, one-tone; ≥ 48 px → regular two-tone. The React `Logo`
  switches at 24 px.
- **On colour:** on iris use `glyph.svg`; on photos or busy backgrounds use the tile; one ink only →
  `mark-mono.svg` / `glyph-mono.svg`.
- **Don’t** recolour the pieces independently, push the key back into the ring, move it to another angle,
  add outlines, shadows or bevels (Liquid
  Glass adds its own on Apple platforms), rotate, stretch, or set the wordmark in another typeface.
- **Typography:** the wordmark is Manrope Bold (SIL OFL 1.1). UI text stays in the system font.

## Platforms

| Where | Files | Notes |
| --- | --- | --- |
| Web (`apps/web`) | `export/web/*` → `src/app/favicon.ico` (16/32/48), `src/app/icon.svg`, `src/app/apple-icon.png` (180), `public/icons/icon-{192,512}.png`, `icon-maskable-{192,512}.png`; `src/app/manifest.ts` | Next.js file conventions add the `<link>` tags; emails use a CSS-only tile and ring (no remote images in security mail) |
| Extension (`apps/extension`) | `export/extension/*` → `static/icons/`; `scripts/icons.mjs` copies them into each build | 16/32 small size, 48 regular, 128 with the Web Store’s 16 px padding; Safari’s toolbar uses `toolbar-{16,32}.png` (template) |
| Safari app | `export/safari/AppIcon.icon` (referenced by the Xcode project, takes precedence), `AppIcon.appiconset` (classic grid, macOS < 26), `Icon.png` | |
| Desktop (`apps/desktop`) | `build/OpenPassword.icon` (mac), `build/icon.icns` (classic fallback), `build/icon.ico` (16–256), `build/icons/` (Linux 16–1024), `assets/trayTemplate{,@2x}.png`, `assets/tray{,@2x}.png`, `assets/tray-win.ico`, `src/renderer/logo.svg` | electron-builder compiles the `.icon` with `actool` → `Assets.car` + `.icns`; this **needs Xcode 26+** on the packaging Mac (otherwise set `mac.icon: build/icon.icns`) |
| Mobile (`apps/mobile`) | `export/mobile/**` → `assets/OpenPassword.icon`, `assets/images/{icon,splash-icon,favicon,android-icon-*}.png` | The generated `ios/` and `android/` projects need `npx expo prebuild --clean` to pick them up; see [export/mobile/README.md](export/mobile/README.md) |

### Apple (macOS 26/27, iOS 26)

Apple’s current guidance (HIG “App icons”, Xcode 27.2 “Creating your app icon using Icon Composer”):
one layered Icon Composer file per app, artwork on a 1024 canvas without background, mask, blur or
shadow, at most four groups, with the system adding Liquid Glass, the platform shape and the dark /
tinted / clear appearances. `OpenPassword.icon` follows that: two SVG layers, two groups, the background as a
fill. Xcode 27 uses the `.icon` instead of an `AppIcon` asset catalog and generates the older-release icon
from it. `ictool` (inside Icon Composer.app) renders the appearances for previews; Xcode 27.2 also renders
the macOS 26 vs 27 generation.

Two quirks found while building it, kept in `masters.mjs`: a dark background only takes effect when the
default fill also lives in `fill-specializations` (not in `fill`), and without an explicit dark fill the
system recolours the ring blue.

## Regenerate

```sh
cd brand
npm ci
npm run all        # masters → export → contact sheet → copy into apps
```

Or step by step: `npm run masters` (geometry → `masters/`), `npm run export` (masters → `export/`),
`npm run contact-sheet`, `npm run integrate` (`node scripts/integrate.mjs --dry-run` lists the copies).
`node scripts/export.mjs web desktop` exports only some platforms.

- The geometry (ring radii, slot width, lift, corner softening) and palette live in `scripts/geometry.mjs`; edit there, not in the SVGs.
- `masters.mjs` re-sets the wordmark when `BRAND_FONT` points at Manrope’s variable TTF
  (github.com/sharanda/manrope); otherwise it reuses the outlines in `masters/wordmark.json`.
- On macOS with Xcode 26+, the Apple exports come from the Icon Composer document (`ictool` renders,
  `iconutil` builds the `.icns`). Elsewhere they fall back to the flat masters and say so.
- After editing the paths, update the inline copies (`logo-64.json`): `apps/web/src/components/icons/logo.tsx`,
  `apps/web/src/components/auth/emergency-kit.ts`, `apps/extension/src/popup/ui.tsx`, `apps/extension/src/content/ui.ts`.
  The email tile in `apps/web/src/server/mail.ts` is drawn with CSS.
