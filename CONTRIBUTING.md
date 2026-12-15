# Contributing to OpenPassword

Thanks for helping. Bug reports, fixes, translations, documentation and testing on hardware we don't have are all
welcome. By taking part you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).

**Security problems never go in a public issue.** See [SECURITY.md](SECURITY.md).

## Before you start

- For anything larger than a small fix, open an issue first so we can agree on the approach.
- Changes to cryptography, the sign-in protocol, stored data formats or permissions always need an issue first, and
  tests with the change.
- Only contribute work you wrote or have the right to license. Don't copy code, text, icons or other assets from
  proprietary products, and don't submit anything obtained by decompiling one.

## Set up

Node.js 22.13 or later.

```bash
npm install
npm run dev      # http://localhost:3000; the sign-up code is printed in the console
```

The layout of the repository is described in the [README](README.md). Each app's README covers its own build.
`apps/mobile` has its own dependencies: run `npm install` there too.

## Check your change

```bash
npm test                 # unit tests in every workspace
scripts/ci.sh checks     # typecheck, lint and unit tests, as CI runs them
scripts/ci.sh            # everything, including end-to-end, Docker and extension builds
```

- If you change what the GitHub Action bundles, rebuild it: `node integrations/github-action/build.mjs`.
- New user-facing text needs a translation entry ([docs/localization.md](docs/localization.md)).
- Database changes need a forward migration and `npm run test:migrations`.

## Pull requests

- Branch from `main`, keep one topic per pull request, and describe what you tested and what you didn't.
- Update the documentation and the `[Unreleased]` section of [CHANGELOG.md](CHANGELOG.md) when behaviour changes.
- Never commit secrets, `.env` files, vault data, signing keys or certificates with private keys.

## Licence

OpenPassword is licensed under [AGPL-3.0-only](LICENSE). Your contributions are accepted under the same licence;
there is no separate contributor agreement.
