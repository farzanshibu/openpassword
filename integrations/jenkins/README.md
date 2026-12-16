# OpenPassword for Jenkins

Two ways to give Jenkins jobs secrets from OpenPassword:

| | Plugin ([`plugin/`](plugin)) | Shared library ([`vars/`](vars)) |
| --- | --- | --- |
| Talks to | an [OpenPassword Connect](../../docs/connect.md) server | the OpenPassword server, through `opw` on the agent |
| Jenkins stores | a Connect access token (`opwc_…`) | a service account token (`opw_sa_…`) |
| Agents need | nothing | the `opw` binary (downloaded by the step), Unix |
| Masking in the log | by Jenkins, as `withCredentials` does | by `opw run`, for its command only |
| Pipeline / Freestyle | both | Pipeline |
| As Jenkins credentials | yes: an `opw://` reference can be a "Secret text" credential | no |

The plugin keeps the service account token away from Jenkins: only the Connect server holds it, and Jenkins gets a
Connect token limited to the vaults you name, read-only. The plugin itself never handles the account's keys.

## The plugin

### Build

Maven and JDK 17 (or Docker):

```sh
cd integrations/jenkins/plugin && mvn -B verify
# or, without a local Maven (from integrations/jenkins: one test reads ../vars):
cd integrations/jenkins
docker run --rm -v "$PWD":/src -w /src/plugin -v opw-m2:/root/.m2 maven:3.9-eclipse-temurin-17 mvn -B verify
```

That runs the tests and writes `plugin/target/openpassword.hpi`. `mvn -B package -DskipTests` only builds it.

Needs **Jenkins 2.541.3 or later**. 2.541.x is the newest LTS line that still runs on Java 17; the plugin also runs
on every later Jenkins (2.555 and later need Java 21). It depends on the Credentials, Plain Credentials, Credentials
Binding, Structs, Jackson 2 API and Pipeline: API / Step API plugins, which most installations already have.

### Install

*Manage Jenkins → Plugins → Advanced settings → Deploy Plugin*: choose `target/openpassword.hpi` and click
**Deploy**. Jenkins installs missing dependencies from its update center (on a controller without internet access,
install them first), then restart Jenkins if it asks to.

Other ways: copy the file to `$JENKINS_HOME/plugins/openpassword.jpi` and restart, or in a Docker image based on
`jenkins/jenkins`: `COPY openpassword.hpi /usr/share/jenkins/ref/plugins/openpassword.jpi`.

### Set up

1. **Run Connect** with a service account that can read the CI vaults, and make a token for Jenkins:

   ```sh
   export OPENPASSWORD_SERVICE_ACCOUNT_TOKEN=opw_sa_…
   opw connect token create --name jenkins --vault CI --expires-in 90d   # prints opwc_… once; read-only
   opw connect serve                                                     # http://127.0.0.1:8484
   ```

   **The Jenkins controller makes the requests**, not the agents, so Connect has to be reachable from the controller:
   on the same machine, in the same container network (`--host 0.0.0.0 --allow-remote`, then
   `http://connect:8484`), or behind a TLS proxy. See [docs/connect.md](../../docs/connect.md).

2. **Add the credentials.** *Manage Jenkins → Credentials → (a store) → Add Credentials*, kind **OpenPassword
   Connect**: the Connect URL, the `opwc_…` token and an ID such as `openpassword-connect`. **Test connection** lists
   the vaults the token can use. Credentials in a folder are only for that folder's jobs, as usual.

   - Plain HTTP is used only for loopback addresses (`127.0.0.1`, `localhost`, `::1`) unless *Allow plain HTTP to
     another machine* is ticked; then the token and the secrets cross the network unencrypted, so only for a network
     you trust. Plain HTTP never goes through a proxy; HTTPS uses Jenkins' proxy settings.
   - For a private certificate authority, add it to the controller JVM's trust store.
   - A service account token (`opw_sa_…`) is refused and never sent.

### Pipeline: `withOpenPassword`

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

- Every reference is resolved with one request before the block starts. If one can't be, the build fails and the
  block doesn't run, with Connect's reason, for example
  `OpenPassword: DB_PASSWORD: No item "database" in vault "CI". (HTTP 404, not_found)` or
  `OpenPassword: Unknown or revoked access token. (HTTP 401, unauthorized) Check the access token in the credentials "openpassword-connect" …`.
- The variables exist only inside the block.
- Their values are masked in the build log (`****`) with the patterns `withCredentials` uses, which also catch quoted
  and escaped forms; each line of a multi-line value (three characters or more) is masked too. Masking only catches
  the exact text: a script that encodes or cuts up a secret can still print it.
- Read the variables in the shell (`sh '… $DB_PASSWORD'`, single quotes). Groovy interpolation
  (`sh "… ${env.DB_PASSWORD}"`) puts the value in the step's arguments; Pipeline warns about it.
- The credentials are looked up like `withCredentials` does: folders, the build's authorization (for example with
  the Authorize Project plugin) and credentials usage tracking.
- References: `opw://<vault>/<item>/[<section>/]<field>[?attribute=otp]`
  ([syntax](../../apps/cli/README.md#secret-references)).
- The Snippet Generator has the step as *withOpenPassword: Set environment variables from OpenPassword*.

### Freestyle jobs

*Build Environment → Set environment variables from OpenPassword*: choose the Connect credentials and add the
variables. They are set for the build steps and masked in the build log, as in Pipeline.

### `opw://` references as Jenkins credentials

*Manage Jenkins → System → OpenPassword*: choose the Connect credentials and list references with a credentials ID.
Each one is offered to every job as a **Secret text** credential, so anything that takes one can use it:

```groovy
withCredentials([string(credentialsId: 'db-password', variable: 'DB_PASSWORD')]) {
  sh './migrate.sh'
}
// declarative: environment { DB_PASSWORD = credentials('db-password') }
```

- The value is resolved through Connect each time a build uses the credential; listing credentials asks nothing.
  When it can't be, the step that uses it fails with
  `CredentialsUnavailableException: Property 'secret' is currently unavailable, reason: OpenPassword: db-password: No item …`
  (and a stack trace, as for any credential that can't be read).
- Only administrators edit the list. Give the Connect credentials the **System** scope: then Jenkins can use them to
  resolve the listed references, but jobs can't use them in `withOpenPassword` to read anything else the token can.
- They behave like global credentials of the system store: every job can use them. Use IDs no other credentials have.
- They aren't stored anywhere, so they don't appear under *Manage Jenkins → Credentials*.

### Configuration as Code

```yaml
credentials:
  system:
    domainCredentials:
      - credentials:
          - openPasswordConnect:
              scope: SYSTEM          # GLOBAL to let jobs use it with withOpenPassword
              id: openpassword-connect
              url: http://connect:8484
              token: "${OPW_CONNECT_TOKEN}"
              allowPlainHttp: true   # only for a private container network
unclassified:
  openPassword:
    connect: openpassword-connect
    credentials:
      - id: db-password
        ref: opw://CI/database/password
        description: Production database
```

### Tests

`mvn verify` runs JenkinsRule tests against a stand-in for Connect (`src/test/java/…/MockConnect.java`): references
resolved, variables only inside the block, masking in the log (Pipeline and Freestyle), a bad token, an unknown
reference, mistakes in the step, a service account token never being sent, the credentials provider, the global
configuration and Configuration as Code, and the shared library handing `connect:` calls to the plugin.

## The shared library

The library needs no plugin of its own: it downloads `opw` on the agent and runs it with a service account token.
Setup and usage: [docs/ci-cd.md](../../docs/ci-cd.md#jenkins).

Both define `withOpenPassword`. When the library is loaded, its global variable hides the plugin's step, so the
library passes calls with `connect:` on to the plugin; calls with `credentialsId:` are its own.

`node --experimental-strip-types --no-warnings --test integrations/jenkins/test/*.test.ts` (from the repository root)
tests the installer the library shares with the CircleCI orb and the GitLab include.
