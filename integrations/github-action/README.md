# OpenPassword GitHub Action

Loads secrets from your self-hosted OpenPassword server into a GitHub Actions job: whole environments (items of the
category *Environment*) and single `opw://vault/item/field` references. Every secret is masked in the log. Secrets
are decrypted on the runner; the server only ever sends ciphertext.

```yaml
steps:
  - uses: actions/checkout@v5
  - uses: OWNER/openpassword/integrations/github-action@COMMIT_SHA
    with:
      service-account-token: ${{ secrets.OPENPASSWORD_SERVICE_ACCOUNT_TOKEN }}
      environments: |
        CI/api
    env:
      NPM_TOKEN: opw://CI/npm/credential
  - run: ./deploy.sh   # sees NPM_TOKEN and every variable of the "api" environment
```

`OWNER` is the account that holds your copy of the repository. Pin a commit SHA: the action handles your secrets.

## Using it from a private repository

The OpenPassword repository is private, so a workflow in another repository can't use the action until you do one of
these:

1. **Allow access** (same owner, and the calling repository is private too): in the OpenPassword repository, open
   *Settings → Actions → General → Access* and choose *Accessible from repositories owned by …* (or *in the
   organization*). Then `uses: OWNER/openpassword/integrations/github-action@COMMIT_SHA` works. GitHub never lets a
   public repository use an action from a private one.
2. **Check it out** with a read-only token or deploy key:

   ```yaml
   - uses: actions/checkout@v5
     with:
       repository: OWNER/openpassword
       ref: COMMIT_SHA
       token: ${{ secrets.OPENPASSWORD_REPO_TOKEN }}
       path: .openpassword
       sparse-checkout: integrations/github-action
       persist-credentials: false
   - uses: ./.openpassword/integrations/github-action
     with:
       service-account-token: ${{ secrets.OPENPASSWORD_SERVICE_ACCOUNT_TOKEN }}
       environments: CI/api
   ```

3. **Copy it** into your repository: `action.yml` and `dist/index.mjs` are all it needs (for example as
   `.github/actions/openpassword/`, then `uses: ./.github/actions/openpassword`). The bundle has no dependencies.

In the OpenPassword repository itself, use `uses: ./integrations/github-action`.

## Inputs

| Input | Default | |
| --- | --- | --- |
| `service-account-token` | | The `opw_sa_…` token, from a repository or environment secret. Or set `OPENPASSWORD_SERVICE_ACCOUNT_TOKEN` on the step. |
| `environments` | | One per line: `<environment>` or `<vault>/<environment>`, by name or id. Write `/` inside a name as `%2F`. |
| `environment` | | The same, for a single one. |
| `vault` | | Vault for environments named without one. |
| `resolve-env` | `true` | Replace `opw://…` references and `{{ opw://… }}` templates in the step's environment variables. |
| `export-env` | `true` | Export to the following steps (`GITHUB_ENV`). |
| `export-outputs` | `true` | Set step outputs: `steps.<id>.outputs.<NAME>`. |

When two environments set the same name, the later one wins; a reference in the step's `env:` wins over both.
To give a secret to one step only, set `export-env: false` and pass the output to that step:

```yaml
- uses: OWNER/openpassword/integrations/github-action@COMMIT_SHA
  id: secrets
  with:
    service-account-token: ${{ secrets.OPENPASSWORD_SERVICE_ACCOUNT_TOKEN }}
    environments: CI/api
    export-env: false
- run: ./publish.sh
  env:
    API_KEY: ${{ steps.secrets.outputs.API_KEY }}
```

Behaviour, limits and security notes: [docs/ci-cd.md](../../docs/ci-cd.md#github-actions).

## Developing

`dist/index.mjs` is committed and built from `src/`, `packages/sdk` and `packages/core`. After changing any of them:

```sh
node integrations/github-action/build.mjs           # rebuild; scripts/ci.sh checks fail when it's out of date
npx tsc --noEmit -p integrations/github-action
node --experimental-strip-types --no-warnings --test integrations/github-action/test/*.test.ts
# against a test server (it creates accounts):
node --experimental-strip-types --no-warnings integrations/github-action/test/action.e2e.ts --server http://127.0.0.1:3410 --data <server data dir>
```
