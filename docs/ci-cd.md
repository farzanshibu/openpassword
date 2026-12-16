# CI/CD

Give a pipeline its secrets from your OpenPassword server instead of copying each one into the CI system. The CI
system keeps a single secret, a service account token; everything else stays in vaults, where you change it once.

| CI system | Integration | Needs the `opw` binary |
| --- | --- | --- |
| [GitHub Actions](#github-actions) | [`integrations/github-action`](../integrations/github-action) | no |
| [CircleCI](#circleci) | orb, [`integrations/circleci/orb.yml`](../integrations/circleci/orb.yml) | yes |
| [GitLab CI](#gitlab-ci) | include, [`integrations/gitlab/openpassword.gitlab-ci.yml`](../integrations/gitlab/openpassword.gitlab-ci.yml) | yes |
| [Jenkins](#jenkins) | plugin (through [Connect](connect.md)) or shared library step, [`integrations/jenkins`](../integrations/jenkins) | plugin: no; library: yes |
| anything else | [`opw` directly](#other-systems) | yes |

## Set up

1. **Put the secrets in a vault for CI.** Either an *Environment* item (each variable is a field whose label is the
   variable's name) or ordinary items that you point at with `opw://<vault>/<item>/<field>`
   ([reference syntax](../apps/cli/README.md#secret-references)).
2. **Create a service account** in the admin console (*Developer → New service account*). Give it only the vaults the
   pipeline needs, with view permission. Copy the token (`opw_sa_…`); it is shown once. Use one service account per
   project or trust level, so that one leaked token doesn't open everything.
3. **Store the token** as a masked, protected secret of the CI system. It contains the server's address and the
   service account's credentials, so whoever has it can read those vaults.
4. **Check the network.** The runner has to reach your server over HTTPS. For a private certificate authority, set
   `NODE_EXTRA_CA_CERTS=/path/to/ca.pem`.

Sign-ins are rate limited, so a large build matrix can be told to slow down. The GitHub Action waits and retries.
With `opw`, run one `opw run` per job where you can.

## GitHub Actions

```yaml
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: farzanshibu/openpassword/integrations/github-action@COMMIT_SHA
        with:
          service-account-token: ${{ secrets.OPENPASSWORD_SERVICE_ACCOUNT_TOKEN }}
          environments: |
            CI/api
            CI/api-production
        env:
          NPM_TOKEN: opw://CI/npm/credential
          DATABASE_URL: postgres://app:{{ opw://CI/database/password }}@db.internal/app
      - run: ./deploy.sh
```

Inputs and other ways to use the action:
[the action's README](../integrations/github-action/README.md).

**Masking.** Every secret is registered with the runner before anything else is printed, including each line of a
multi-line value (lines shorter than three characters are left alone) and the password inside a URL. Plain-text
variables of an environment (not concealed) stay readable. Masking only catches the exact text: a script that
encodes or cuts up a secret can still print it.

**Refused names.** With `export-env` on, the step fails, and exports nothing, when a name would change how later
steps run programs or belongs to the runner: `PATH`, `HOME`, `SHELL`, `BASH_ENV`, `NODE_OPTIONS`, `PYTHONPATH`,
`JAVA_TOOL_OPTIONS`, `GIT_SSH_COMMAND`, `GIT_CONFIG*`, `LD_*`, `DYLD_*`, `GITHUB_*`, `RUNNER_*`, `ACTIONS_*`,
`INPUT_*` and similar ([full list](../integrations/github-action/src/github.ts)). For a token you'd call
`GITHUB_TOKEN`, use `GH_TOKEN`. The list can't be complete, so treat edit access to a vault that CI reads as access
to the pipeline.

**Things to know**

- Put references in the `env:` of the action's step. Don't put text that other people write (pull request titles,
  issue bodies, commit messages) in that `env:`, because a reference inside it would be followed. `resolve-env: false`
  turns references off.
- Exported variables are visible to every later step of the job, third-party actions included. Use
  `export-env: false` and step outputs to narrow that.
- GitHub drops job outputs that contain a masked value: load the secrets in each job that needs them.
- Workflows started by pull requests from forks get no secrets. Don't work around that with `pull_request_target`
  and a checkout of the pull request's code.
- `opw://` references inside an environment's values are not followed; values are used as stored.
- The action runs on Node 24, so self-hosted runners need a current version.

## The `opw` binary

CircleCI, GitLab and the Jenkins shared library use the [command-line tool](../apps/cli/README.md). **There are no public release
downloads yet**, so where it comes from is a parameter. Either:

- build the binaries (`npm run build:bin -w @openpassword/cli`, which needs [bun](https://bun.sh)) and host
  `apps/cli/dist/bin/`, including `SHA256SUMS`, somewhere your CI can reach: an artifact repository, object storage or
  a web server. Point the download URL at that directory; or
- bake `opw` into your build image and leave the download URL empty.

Release assets of a private GitHub repository can't be downloaded from their ordinary URL; copy them to your own
storage. When the storage wants authentication, set `OPW_DOWNLOAD_HEADER` (for example `Authorization: Bearer …`).

The templates check the binary's SHA-256. Set the expected checksum (`sha256` / `OPW_SHA256`): checking against
`SHA256SUMS` from the same server only catches damaged downloads, not a replaced binary. The Linux binaries need
glibc (Debian, Ubuntu and the like, not Alpine) and `curl` to download.

`opw run` puts secrets only in the environment of the command you give it, and masks them in that command's output.
Variables named in environments are not filtered the way the GitHub Action filters them: whoever can edit an
environment can set `PATH` or `NODE_OPTIONS` for the command. The command also inherits the service account token;
drop it with `opw run … -- env -u OPENPASSWORD_SERVICE_ACCOUNT_TOKEN ./script.sh` if it shouldn't have it.

`opw run` also follows `opw://` references found in variables your CI system sets. The GitLab include and the Jenkins
library step remove commit and change titles, messages and author names that contain one, because outsiders write those.

`--environment` takes an environment's name or id; `--vault` says where to look.

## CircleCI

The orb is a single file. Publish it under your namespace as a private orb
(`circleci orb publish integrations/circleci/orb.yml <namespace>/openpassword@1.0.0`), or copy its `commands` into
your `.circleci/config.yml`. Put `OPENPASSWORD_SERVICE_ACCOUNT_TOKEN` in a context or in the project's variables.

```yaml
version: 2.1
orbs:
  openpassword: my-namespace/openpassword@1.0.0
jobs:
  deploy:
    docker:
      - image: cimg/base:current
    steps:
      - checkout
      - openpassword/install:
          download-base-url: https://files.example.com/opw/0.1.0
          sha256: "…"
      - openpassword/run:
          vault: CI
          environments: |
            api
            api-production
          command: ./deploy.sh
workflows:
  deploy:
    jobs:
      - deploy:
          context: openpassword
```

`openpassword/run` also takes `env-file` (a `.env` file of the checkout whose values may be references),
`token-variable` (another variable name for the token) and `step-name`. References in the job's own `environment:`
are resolved too.

## GitLab CI

GitLab can't include a file from a private GitHub repository: copy `openpassword.gitlab-ci.yml` into your project, or
into a GitLab project your pipelines include from. Under *Settings → CI/CD → Variables* set
`OPENPASSWORD_SERVICE_ACCOUNT_TOKEN` (masked, and protected if only protected branches deploy),
`OPW_DOWNLOAD_BASE_URL` and optionally `OPW_SHA256`.

```yaml
include:
  - local: openpassword.gitlab-ci.yml

deploy:
  extends: .openpassword
  image: debian:stable
  before_script:
    - apt-get update -qq && apt-get install -qq -y curl ca-certificates
    - !reference [.openpassword, before_script]
  script:
    - opw run --environment api --vault CI -- ./deploy.sh
```

Don't write secrets into `artifacts:reports:dotenv` to pass them to another job: those files are stored in plain text.
Load them again in that job.

## Jenkins

Two options, described in full in [`integrations/jenkins/README.md`](../integrations/jenkins/README.md):

- **The plugin** ([`integrations/jenkins/plugin`](../integrations/jenkins/plugin)) gets secrets from an
  [OpenPassword Connect](connect.md) server, so Jenkins stores a read-only Connect token (`opwc_…`) instead of the
  service account token, and agents need nothing installed. Pipeline step, Freestyle jobs, and `opw://` references
  as ordinary *Secret text* credentials.
- **The shared library** downloads `opw` on the agent and runs it with a service account token.

### Plugin

Build it with Maven and JDK 17 (`mvn -B verify` in `integrations/jenkins/plugin`), or with Docker. Either runs the
tests and writes `integrations/jenkins/plugin/target/openpassword.hpi`:

```sh
cd integrations/jenkins
docker run --rm -v "$PWD":/src -w /src/plugin -v opw-m2:/root/.m2 maven:3.9-eclipse-temurin-17 mvn -B verify
```

Install it under *Manage Jenkins → Plugins → Advanced settings → Deploy Plugin* (choose the `.hpi`, **Deploy**,
restart if asked). It needs Jenkins 2.541.3 or later.

Then run Connect where the **Jenkins controller** can reach it (the controller makes the requests, not the agents),
create a token for Jenkins with `opw connect token create --name jenkins --vault CI`, and add it under *Manage Jenkins
→ Credentials* as kind **OpenPassword Connect** (the Connect URL and the `opwc_…` token; **Test connection** checks
both).

```groovy
pipeline {
  agent any
  stages {
    stage('Deploy') {
      steps {
        withOpenPassword(connect: 'openpassword-connect', secrets: [
          [envVar: 'DB_PASSWORD', ref: 'opw://CI/database/password'],
          [envVar: 'NPM_TOKEN',   ref: 'opw://CI/npm/credential'],
        ]) {
          sh './deploy.sh'
        }
      }
    }
  }
}
```

- The references are resolved with one request before the block starts. If one can't be, the build fails with
  Connect's reason (`OpenPassword: DB_PASSWORD: No item "database" in vault "CI". (HTTP 404, not_found)`) and the
  block doesn't run.
- The variables exist only inside the block, and their values are masked in the build log the way `withCredentials`
  masks, including each line of a multi-line value. Masking only catches the exact text.
- Freestyle jobs: *Build Environment → Set environment variables from OpenPassword*.
- *Manage Jenkins → System → OpenPassword* turns listed references into *Secret text* credentials for every job
  (`withCredentials([string(credentialsId: 'db-password', variable: 'DB_PASSWORD')])`), resolved when a build uses
  them. Give the Connect credentials the *System* scope there, so jobs get only the listed references.
- Plain HTTP is only used for loopback unless the credentials allow it, and a service account token is refused.

### Shared library

The shared library lives in a subdirectory. In *Manage Jenkins → System → Global Pipeline Libraries* (or a folder's
libraries) add a library named `openpassword` with *Modern SCM*, this repository, a read-only credential and
**Library Path** `integrations/jenkins/`. Store the token as a *Secret text* credential. Needs the Pipeline: Shared
Groovy Libraries, Credentials Binding and Plain Credentials plugins, and Unix agents.

```groovy
@Library('openpassword') _

pipeline {
  agent any
  stages {
    stage('Deploy') {
      steps {
        withOpenPassword(credentialsId: 'openpassword-token',
                     downloadBaseUrl: 'https://files.example.com/opw/0.1.0',
                     sha256: '…') {
          sh 'opw run --environment api --vault CI -- ./deploy.sh'
        }
      }
    }
  }
}
```

Keep the `sh` script in single quotes, so that Groovy never pastes a secret into it. The step removes the downloaded
binary and `opw`'s encrypted session cache when the block ends.

The library and the plugin both define `withOpenPassword`, and a loaded library hides the plugin's step: the library
passes calls with `connect:` on to the plugin.

## Other systems

Any runner that can execute a binary works the same way:

```sh
export OPENPASSWORD_SERVICE_ACCOUNT_TOKEN=…            # from the CI system's secret store
export OPENPASSWORD_KEYCHAIN=0 OPENPASSWORD_CONFIG_DIR="$(mktemp -d)"
opw run --environment api --vault CI -- ./deploy.sh
opw inject -i config.yml.tpl -o config.yml         # writes secrets to disk: delete the file afterwards
```

`opw read` prints a secret unmasked; prefer `opw run` in logs other people can read. For jobs that run JavaScript,
[`@openpassword/sdk`](../packages/sdk/README.md) does the same from code.

## If a token leaks

Delete the service account in the admin console, create a new one, and rotate the secrets it could read: deleting the
account stops new sign-ins, but not the use of values that were already read.
